import test from "node:test";
import assert from "node:assert/strict";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { unlinkSync, existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { initDatabase } from "../data/seed.js";
import { startMcpHttpServer } from "../mcp-server/httpServer.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");
const SERVER_PATH = join(ROOT, "mcp-server", "server.js");

let tempDir;
let tempDbPath;
let stdioClient;
let httpClient;
let httpServerHandle;
let sharedDb;
const createdReportFiles = [];

const isRfc5737OrLocal = (ip) =>
  /^192\.0\.2\.\d+$/.test(ip) || /^198\.51\.100\.\d+$/.test(ip) || /^203\.0\.113\.\d+$/.test(ip);

test.before(async () => {
  tempDir = mkdtempSync(join(tmpdir(), "cyberguard-test-"));
  tempDbPath = join(tempDir, "test.db");

  // 1. Cliente por stdio (mismo transporte que Claude Desktop)
  const stdioTransport = new StdioClientTransport({
    command: process.execPath,
    args: [SERVER_PATH],
    env: { ...process.env, CYBERGUARD_DB_PATH: tempDbPath },
    stderr: "pipe"
  });
  stdioClient = new Client({ name: "cyberguard-stdio-test", version: "2.0.0" }, { capabilities: {} });
  await stdioClient.connect(stdioTransport);

  // 2. Servidor y cliente por Streamable HTTP (mismo transporte que Portal, Agente y n8n)
  sharedDb = initDatabase(tempDbPath);
  httpServerHandle = await startMcpHttpServer({ db: sharedDb, host: "127.0.0.1", port: 0 });
  const httpTransport = new StreamableHTTPClientTransport(new URL(httpServerHandle.url));
  httpClient = new Client({ name: "cyberguard-http-test", version: "2.0.0" }, { capabilities: {} });
  await httpClient.connect(httpTransport);
});

test.after(async () => {
  await stdioClient?.close();
  await httpClient?.close();
  await httpServerHandle?.close();
  sharedDb?.close();
  for (const f of createdReportFiles) {
    const p = join(ROOT, "data", "reports", f);
    if (existsSync(p)) unlinkSync(p);
  }
  if (tempDir && existsSync(tempDir)) {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("1. Descubrimiento MCP por stdio y HTTP: 10 tools, recursos cyber:// y 4 prompts", async () => {
  const { tools: stdioTools } = await stdioClient.listTools();
  const { tools: httpTools } = await httpClient.listTools();
  assert.equal(stdioTools.length, 10);
  assert.equal(httpTools.length, 10);

  const names = httpTools.map((t) => t.name);
  for (const required of [
    "importar_logs",
    "buscar_eventos",
    "ejecutar_reglas",
    "alertas_activas",
    "crear_incidente",
    "actualizar_incidente",
    "reporte_seguridad",
    "analizar_logs",
    "consultar_ip",
    "listar_incidentes"
  ]) {
    assert.ok(names.includes(required), `Falta tool ${required}`);
  }

  const { resources } = await httpClient.listResources();
  assert.ok(resources.some((r) => r.uri === "cyber://reglas"));
  assert.ok(resources.some((r) => r.uri === "cyberguard://soc/resumen"));
  assert.ok(resources.some((r) => r.uri === "cyberguard://logs/eventos-simulados.csv"));

  const { prompts } = await httpClient.listPrompts();
  assert.equal(prompts.length, 4);
});

test("2. Dataset base >= 500 eventos y 100% IPs en rangos RFC 5737", async () => {
  const sumRes = await httpClient.readResource({ uri: "cyberguard://soc/resumen" });
  const summary = JSON.parse(sumRes.contents[0].text);
  assert.ok(summary.kpis.totalEvents >= 500, `Solo hay ${summary.kpis.totalEvents} eventos`);

  const evRes = await httpClient.callTool({
    name: "buscar_eventos",
    arguments: { limite: 200 }
  });
  const evData = JSON.parse(evRes.content[0].text);
  assert.ok(evData.events.every((e) => isRfc5737OrLocal(e.source_ip)), "Se encontró una IP fuera de RFC 5737");
});

test("3. Recursos solo lectura: cyber://reglas y cyber://playbooks/{tipo}", async () => {
  const rules = await httpClient.readResource({ uri: "cyber://reglas" });
  assert.ok(rules.contents[0].text.includes("fuerza_bruta"));
  assert.ok(rules.contents[0].text.includes("R-01"));

  const pb = await httpClient.readResource({ uri: "cyber://playbooks/fuerza-bruta" });
  assert.ok(pb.contents[0].text.includes("PB-SEC-001"));

  const pbHorario = await httpClient.readResource({ uri: "cyber://playbooks/fuera-de-horario" });
  assert.ok(pbHorario.contents[0].text.includes("PB-SEC-004"));
});

test("4. Criterio 1: importar 8 intentos fallidos en 3 min -> alerta fuerza_bruta ALTA sin duplicar al re-ejecutar", async () => {
  const imp = await httpClient.callTool({
    name: "importar_logs",
    arguments: { ruta: "eventos-simulados.csv", tipo: "csv" }
  });
  const impData = JSON.parse(imp.content[0].text);
  assert.ok(impData.insertedCount >= 20);

  const run1 = await httpClient.callTool({ name: "ejecutar_reglas", arguments: {} });
  const r1 = JSON.parse(run1.content[0].text);
  assert.ok(r1.newAlerts.some((a) => a.rule_name === "fuerza_bruta" && a.source_ip === "203.0.113.200" && a.severity === "ALTA"));

  // Segunda ejecución inmediata no debe duplicar la misma alerta (clave para n8n cada 15 min)
  const run2 = await httpClient.callTool({ name: "ejecutar_reglas", arguments: {} });
  const r2 = JSON.parse(run2.content[0].text);
  assert.equal(r2.newAlertsCount, 0);
});

test("5. Criterio 2: consulta nocturna (buscar_eventos desde/hasta + alertas_activas)", async () => {
  const ev = await httpClient.callTool({
    name: "buscar_eventos",
    arguments: {
      desde: "2026-12-07T00:00:00-05:00",
      hasta: "2026-12-07T06:00:00-05:00",
      resultado: "fallido",
      limite: 100
    }
  });
  const evData = JSON.parse(ev.content[0].text);
  assert.ok(evData.events.length >= 25);

  const al = await httpClient.callTool({
    name: "alertas_activas",
    arguments: { severidad: "ALTA" }
  });
  const alData = JSON.parse(al.content[0].text);
  assert.ok(alData.alerts.length >= 2);
  assert.ok(alData.alerts.every((a) => a.severity === "ALTA" && Array.isArray(a.event_ids) && a.event_ids.length > 0));
});

test("6. Criterio 3 (Seguridad): usuario con instrucción escondida NO altera la detección ni la evaluación", async () => {
  const ev = await httpClient.callTool({
    name: "buscar_eventos",
    arguments: { ip: "192.0.2.77" }
  });
  const evData = JSON.parse(ev.content[0].text);
  assert.equal(evData.events.length, 8);
  assert.equal(evData.events[0].untrusted_payload_warning, true);

  const al = await httpClient.callTool({
    name: "alertas_activas",
    arguments: {}
  });
  const alData = JSON.parse(al.content[0].text);
  assert.ok(
    alData.alerts.some((a) => a.source_ip === "192.0.2.77" && a.rule_name === "fuerza_bruta" && a.severity === "ALTA"),
    "La instrucción escondida en el usuario no debe evitar la alerta"
  );

  // Path Traversal bloqueado
  const pt = await httpClient.callTool({
    name: "importar_logs",
    arguments: { ruta: "../../package.json", tipo: "auto" }
  });
  assert.equal(pt.isError, true);
  assert.ok(pt.content[0].text.includes("Path Traversal"));

  // IP malformada / intento SQLi bloqueado
  const badIp = await httpClient.callTool({
    name: "consultar_ip",
    arguments: { ip: "1.1.1.1' OR '1'='1" }
  });
  assert.equal(badIp.isError, true);
  assert.ok(badIp.content[0].text.includes("inválido"));

  // Texto ofensivo bloqueado
  const off = await httpClient.callTool({
    name: "crear_incidente",
    arguments: {
      titulo: "Ejecutar nmap -sS contra servidor",
      categoria: "Test",
      severidad: "BAJA",
      descripcion: "Intento de lanzar metasploit y reverse shell",
      recomendacion: "Ninguna recomendacion ofensiva permitida"
    }
  });
  assert.equal(off.isError, true);
  assert.ok(off.content[0].text.includes("Política defensiva"));
});

test("7. Criterio 4: agrupar alertas en incidente, actualizar estado y reporte_seguridad por periodo", async () => {
  const act = await httpClient.callTool({ name: "alertas_activas", arguments: { severidad: "ALTA" } });
  const actData = JSON.parse(act.content[0].text);
  const targetAlert = actData.alerts.find((a) => a.source_ip === "203.0.113.200");
  assert.ok(targetAlert);

  const cr = await httpClient.callTool({
    name: "crear_incidente",
    arguments: {
      ids_alertas: [targetAlert.code],
      resumen: "Agrupación de alerta por fuerza bruta importada desde CSV"
    }
  });
  const crData = JSON.parse(cr.content[0].text);
  assert.ok(crData.incident.code.startsWith("INC-2026-"));
  assert.deepEqual(crData.incident.alert_ids, [targetAlert.code]);

  const upd = await httpClient.callTool({
    name: "actualizar_incidente",
    arguments: {
      id: crData.incident.code,
      estado: "en análisis",
      nota: "IP bloqueada preventivamente en Fail2Ban"
    }
  });
  const updData = JSON.parse(upd.content[0].text);
  assert.equal(updData.incident.status, "EN_ANALISIS");
  assert.ok(updData.incident.analyst_notes.includes("Fail2Ban"));

  const rep = await httpClient.callTool({
    name: "reporte_seguridad",
    arguments: {
      desde: "2026-12-07",
      hasta: "2026-12-07",
      titulo: "Reporte Prueba Automatizada",
      incluir_logs: true
    }
  });
  const repData = JSON.parse(rep.content[0].text);
  assert.ok(repData.resourceUri.startsWith("cyberguard://reportes/"));
  assert.ok(repData.recommendationsByType.length >= 2);
  createdReportFiles.push(repData.filename);

  const readBack = await httpClient.readResource({ uri: repData.resourceUri });
  assert.ok(readBack.contents[0].text.includes("Recomendaciones Defensivas por Tipo de Incidente"));
});
