import test from "node:test";
import assert from "node:assert/strict";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { unlinkSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");
const SERVER_PATH = join(ROOT, "mcp-server", "server.js");

let client;
let transport;
const createdReportFiles = [];

test.before(async () => {
  transport = new StdioClientTransport({
    command: process.execPath,
    args: [SERVER_PATH],
    stderr: "pipe"
  });
  client = new Client({ name: "cyberguard-test-client", version: "1.0.0" }, { capabilities: {} });
  await client.connect(transport);
});

test.after(async () => {
  if (client) await client.close();
  for (const f of createdReportFiles) {
    const p = join(ROOT, "data", "reports", f);
    if (existsSync(p)) unlinkSync(p);
  }
});

test("1. Descubrimiento MCP: expone 8 Tools, Resources y 2 Prompts", async () => {
  const { tools } = await client.listTools();
  assert.equal(tools.length, 8);
  const names = tools.map((t) => t.name);
  assert.ok(names.includes("analizar_logs"));
  assert.ok(names.includes("consultar_eventos"));
  assert.ok(names.includes("detectar_patrones_sospechosos"));
  assert.ok(names.includes("consultar_ip"));
  assert.ok(names.includes("registrar_incidente"));
  assert.ok(names.includes("generar_reporte_seguridad"));

  const { resources } = await client.listResources();
  assert.ok(resources.some((r) => r.uri === "cyberguard://soc/resumen"));
  assert.ok(resources.some((r) => r.uri === "cyberguard://logs/auth.log"));
  assert.ok(resources.some((r) => r.uri === "cyberguard://playbooks/fuerza-bruta-ssh.md"));

  const { prompts } = await client.listPrompts();
  assert.equal(prompts.length, 2);
});

test("2. MCP Resources: lee auth.log, playbook defensivo y resumen JSON", async () => {
  const logRes = await client.readResource({ uri: "cyberguard://logs/auth.log" });
  assert.ok(logRes.contents[0].text.includes("Failed password"));

  const pbRes = await client.readResource({ uri: "cyberguard://playbooks/fuerza-bruta-ssh.md" });
  assert.ok(pbRes.contents[0].text.includes("PB-SEC-001"));

  const sumRes = await client.readResource({ uri: "cyberguard://soc/resumen" });
  const parsed = JSON.parse(sumRes.contents[0].text);
  assert.ok(parsed.kpis.totalEvents >= 20);
});

test("3. Tool analizar_logs: detecta fuerza bruta SSH, SQLi y escaneo de puertos", async () => {
  const ssh = await client.callTool({ name: "analizar_logs", arguments: { archivo: "auth.log" } });
  const sshData = JSON.parse(ssh.content[0].text);
  assert.ok(sshData.findings.some((f) => f.type === "SSH_BRUTE_FORCE"));
  assert.ok(sshData.findings.some((f) => f.type === "PRIVILEGE_ESCALATION"));

  const web = await client.callTool({ name: "analizar_logs", arguments: { archivo: "web-access.log" } });
  const webData = JSON.parse(web.content[0].text);
  assert.ok(webData.findings.some((f) => f.type === "SQL_INJECTION"));
  assert.ok(webData.findings.some((f) => f.type === "PATH_TRAVERSAL"));

  const fw = await client.callTool({ name: "analizar_logs", arguments: { archivo: "firewall.log" } });
  const fwData = JSON.parse(fw.content[0].text);
  assert.ok(fwData.findings.some((f) => f.type === "PORT_SCAN"));
  assert.ok(fwData.findings.some((f) => f.type === "SUSPICIOUS_EGRESS_C2"));
});

test("4. Tool consultar_eventos y detectar_patrones_sospechosos sobre SQLite", async () => {
  const ev = await client.callTool({
    name: "consultar_eventos",
    arguments: { severidad: "CRITICA", limite: 10 }
  });
  const evData = JSON.parse(ev.content[0].text);
  assert.ok(evData.events.length >= 4);
  assert.ok(evData.events.every((e) => e.severity === "CRITICA"));

  const pat = await client.callTool({
    name: "detectar_patrones_sospechosos",
    arguments: { umbral_intentos: 3 }
  });
  const patData = JSON.parse(pat.content[0].text);
  assert.ok(patData.dbPatterns.repeatedOffenderIps.length >= 2);
  assert.ok(patData.logCorrelation.totalFindings >= 5);
});

test("5. Tool consultar_ip: enriquece IP simulada con inteligencia local", async () => {
  const res = await client.callTool({ name: "consultar_ip", arguments: { ip: "203.0.113.45" } });
  const data = JSON.parse(res.content[0].text);
  assert.equal(data.networkScope.scope, "SIMULATION_TESTNET");
  assert.equal(data.riskAssessment.level, "CRITICO");
  assert.ok(data.localActivity.eventsCount >= 4);
});

test("6. Tool generar_reporte_seguridad: crea archivo Markdown y lo expone como Resource MCP", async () => {
  const res = await client.callTool({
    name: "generar_reporte_seguridad",
    arguments: { titulo: "Reporte Prueba Automatizada", incluir_logs: true }
  });
  const data = JSON.parse(res.content[0].text);
  assert.ok(data.resourceUri.startsWith("cyberguard://reportes/"));
  createdReportFiles.push(data.filename);

  const readBack = await client.readResource({ uri: data.resourceUri });
  assert.ok(readBack.contents[0].text.includes("Reporte Prueba Automatizada"));
});

test("7. Seguridad defensiva: bloquea Path Traversal, IP malformada y comandos ofensivos", async () => {
  // Path traversal en analizar_logs
  const pt = await client.callTool({
    name: "analizar_logs",
    arguments: { archivo: "../../package.json" }
  });
  assert.equal(pt.isError, true);
  assert.ok(pt.content[0].text.includes("Path Traversal"));

  // IP malformada / intento SQLi en consultar_ip
  const badIp = await client.callTool({
    name: "consultar_ip",
    arguments: { ip: "1.1.1.1' OR '1'='1" }
  });
  assert.equal(badIp.isError, true);
  assert.ok(badIp.content[0].text.includes("inválido"));

  // Bloqueo de contenido ofensivo en registrar_incidente
  const off = await client.callTool({
    name: "registrar_incidente",
    arguments: {
      titulo: "Ejecutar nmap -sS contra servidor",
      categoria: "Test",
      severidad: "BAJA",
      descripcion: "Intento de lanzar metasploit y reverse shell sobre red externa",
      recomendacion: "Ninguna recomendacion ofensiva permitida"
    }
  });
  assert.equal(off.isError, true);
  assert.ok(off.content[0].text.includes("Política defensiva"));
});
