import "dotenv/config";
import express from "express";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { initDatabase } from "../data/seed.js";
import { startMcpHttpServer } from "../mcp-server/httpServer.js";
import { mcpClient } from "./mcpClient.js";
import { getAiStatus, runAiChat, updateAiConfig } from "./aiAgent.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const FRONTEND_DIR = join(__dirname, "..", "web", "dist");
const PORT = Number(process.env.PORT || 3080);
// Solo localhost por defecto: la API no tiene login, no debe quedar expuesta a la red.
const HOST = process.env.HOST || "127.0.0.1";

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "256kb" }));

// Rate-limiting defensivo básico en memoria para protección del backend
const requestBuckets = new Map();
app.use("/api", (req, res, next) => {
  const ip = req.ip || "local";
  const now = Date.now();
  const bucket = requestBuckets.get(ip) || { count: 0, resetAt: now + 60_000 };
  if (now > bucket.resetAt) {
    bucket.count = 0;
    bucket.resetAt = now + 60_000;
  }
  bucket.count++;
  requestBuckets.set(ip, bucket);
  if (bucket.count > 240) {
    return res.status(429).json({
      error: "Límite de solicitudes excedido (protección defensiva rate-limit). Intenta de nuevo en unos segundos."
    });
  }
  next();
});

app.use(express.static(FRONTEND_DIR));

/* ── ESTADO DEL SISTEMA Y CAPACIDADES MCP ── */
app.get("/api/health", async (_req, res) => {
  try {
    await mcpClient.ensureConnected();
    const [tools, resources, ai] = await Promise.all([
      mcpClient.listTools("HEALTH"),
      mcpClient.listResources("HEALTH"),
      getAiStatus()
    ]);
    res.json({
      status: "OK",
      mcpConnected: mcpClient.connected,
      mcpTransport: mcpClient.transportMode,
      mcpEndpoint: mcpClient.transportMode === "HTTP" ? mcpClient.httpUrl : "stdio",
      toolsCount: tools.length,
      resourcesCount: resources.resources.length,
      resourceTemplatesCount: resources.resourceTemplates.length,
      ai
    });
  } catch (err) {
    res.status(500).json({ status: "ERROR", error: err.message });
  }
});

app.get("/api/mcp/capabilities", async (_req, res) => {
  try {
    const [tools, resData, prompts] = await Promise.all([
      mcpClient.listTools("INSPECTOR"),
      mcpClient.listResources("INSPECTOR"),
      mcpClient.listPrompts()
    ]);
    res.json({
      tools,
      resources: resData.resources,
      resourceTemplates: resData.resourceTemplates,
      prompts
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get("/api/mcp/traces", (req, res) => {
  const limit = Math.min(100, Math.max(1, Number(req.query.limit || 40)));
  res.json({ traces: mcpClient.getTraces(limit) });
});

app.delete("/api/mcp/traces", (_req, res) => {
  mcpClient.clearTraces();
  res.json({ ok: true });
});

/* ── DASHBOARD SOC (100% vía MCP Client -> MCP Server) ── */
app.get("/api/dashboard", async (_req, res) => {
  try {
    const [summaryRes, alertsRes, incidentsRes, eventsRes] = await Promise.all([
      mcpClient.readResource("cyberguard://soc/resumen", "DASHBOARD"),
      mcpClient.callTool("alertas_activas", {}, "DASHBOARD"),
      mcpClient.callTool("listar_incidentes", {}, "DASHBOARD"),
      mcpClient.callTool("buscar_eventos", { limite: 12 }, "DASHBOARD")
    ]);
    res.json({
      summary: JSON.parse(summaryRes.text),
      activeAlerts: alertsRes.data.alerts || [],
      incidents: incidentsRes.data.incidents || [],
      recentEvents: eventsRes.data.events || []
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/* ── EVENTOS, REGLAS Y ALERTAS ── */
app.get("/api/events", async (req, res) => {
  try {
    const args = {};
    if (req.query.ip) args.ip = String(req.query.ip);
    if (req.query.ip_origen) args.ip = String(req.query.ip_origen);
    if (req.query.usuario) args.usuario = String(req.query.usuario);
    if (req.query.desde) args.desde = String(req.query.desde);
    if (req.query.hasta) args.hasta = String(req.query.hasta);
    if (req.query.resultado) args.resultado = String(req.query.resultado);
    if (req.query.severidad) args.severidad = String(req.query.severidad);
    if (req.query.tipo_evento) args.tipo_evento = String(req.query.tipo_evento);
    if (req.query.busqueda) args.busqueda = String(req.query.busqueda);
    if (req.query.limite) args.limite = Number(req.query.limite);

    const out = await mcpClient.callTool("buscar_eventos", args, "USER_ACTION");
    res.json(out.data);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.get("/api/alerts", async (req, res) => {
  try {
    const args = {};
    if (req.query.severidad) args.severidad = String(req.query.severidad);
    const out = await mcpClient.callTool("alertas_activas", args, "USER_ACTION");
    res.json(out.data);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post("/api/rules/run", async (req, res) => {
  try {
    const { desde, hasta } = req.body || {};
    const args = {};
    if (desde) args.desde = String(desde);
    if (hasta) args.hasta = String(hasta);
    const out = await mcpClient.callTool("ejecutar_reglas", args, "USER_ACTION");
    res.json(out.data);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.get("/api/patterns", async (req, res) => {
  try {
    const args = {};
    if (req.query.desde) args.desde = String(req.query.desde);
    if (req.query.hasta) args.hasta = String(req.query.hasta);
    const out = await mcpClient.callTool("ejecutar_reglas", args, "USER_ACTION");
    res.json(out.data);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

/* ── LOGS (Resource Read + Import + Analyze) ── */
app.get("/api/logs/:archivo", async (req, res) => {
  try {
    const archivo = req.params.archivo;
    const resource = await mcpClient.readResource(`cyberguard://logs/${archivo}`, "USER_ACTION");
    res.json(resource);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post("/api/logs/import", async (req, res) => {
  try {
    const { ruta, tipo } = req.body || {};
    const out = await mcpClient.callTool(
      "importar_logs",
      { ruta: String(ruta || ""), tipo: String(tipo || "auto") },
      "USER_ACTION"
    );
    res.status(201).json(out.data);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post("/api/logs/analyze", async (req, res) => {
  try {
    const { archivo, contenido_personalizado } = req.body || {};
    const args = {};
    if (archivo) args.archivo = String(archivo);
    if (contenido_personalizado) args.contenido_personalizado = String(contenido_personalizado);
    const out = await mcpClient.callTool("analizar_logs", args, "USER_ACTION");
    res.json(out.data);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

/* ── INTELIGENCIA IP (OSINT AUTORIZADO) ── */
app.get("/api/ip/:ip", async (req, res) => {
  try {
    const out = await mcpClient.callTool("consultar_ip", { ip: req.params.ip }, "USER_ACTION");
    res.json(out.data);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

/* ── INCIDENTES SOC ── */
app.get("/api/incidents", async (req, res) => {
  try {
    const args = {};
    if (req.query.estado) args.estado = String(req.query.estado);
    if (req.query.severidad) args.severidad = String(req.query.severidad);
    const out = await mcpClient.callTool("listar_incidentes", args, "USER_ACTION");
    res.json(out.data);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post("/api/incidents", async (req, res) => {
  try {
    const out = await mcpClient.callTool("crear_incidente", req.body || {}, "USER_ACTION");
    res.status(201).json(out.data);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.patch("/api/incidents/:code", async (req, res) => {
  try {
    const body = req.body || {};
    const estado = body.estado || body.nuevo_estado;
    const nota = body.nota ?? body.notas_analista;
    const out = await mcpClient.callTool(
      "actualizar_incidente",
      {
        id: req.params.code,
        estado,
        nota
      },
      "USER_ACTION"
    );
    res.json(out.data);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

/* ── RECURSOS (REGLAS, PLAYBOOKS Y REPORTES) ── */
app.get("/api/resources/read", async (req, res) => {
  try {
    const uri = String(req.query.uri || "");
    if (!uri.startsWith("cyber://") && !uri.startsWith("cyberguard://")) {
      return res.status(400).json({ error: "URI de recurso inválida. Debe iniciar con cyber:// o cyberguard://" });
    }
    const resource = await mcpClient.readResource(uri, "USER_ACTION");
    res.json(resource);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post("/api/reports/generate", async (req, res) => {
  try {
    const { desde, hasta, titulo, incluir_logs } = req.body || {};
    const args = {
      titulo: titulo || "Reporte Ejecutivo SOC CyberGuard",
      incluir_logs: incluir_logs !== false
    };
    if (desde) args.desde = String(desde);
    if (hasta) args.hasta = String(hasta);

    const out = await mcpClient.callTool("reporte_seguridad", args, "USER_ACTION");
    res.status(201).json(out.data);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

/* ── ASISTENTE IA + CONFIGURACIÓN DE PROVEEDOR ── */
app.get("/api/ai/status", async (_req, res) => {
  res.json(await getAiStatus());
});

app.post("/api/ai/config", async (req, res) => {
  try {
    const { provider, model } = req.body || {};
    const status = await updateAiConfig({ provider, model });
    res.json(status);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post("/api/chat", async (req, res) => {
  try {
    const { message, history } = req.body || {};
    if (!message || typeof message !== "string" || !message.trim()) {
      return res.status(400).json({ error: "Escribe un mensaje para consultar al asistente CyberGuard." });
    }
    const result = await runAiChat(message.trim(), Array.isArray(history) ? history : []);
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get("*", (_req, res) => {
  res.sendFile(join(FRONTEND_DIR, "index.html"));
});

let embeddedMcpHttp = null;
let sharedDb = null;

async function isExternalMcpReachable(mcpUrl) {
  try {
    const healthUrl = mcpUrl.replace(/\/mcp\/?$/, "/health");
    const res = await fetch(healthUrl, { signal: AbortSignal.timeout(1000) });
    return res.ok;
  } catch {
    return false;
  }
}

async function start() {
  try {
    const mode = (process.env.MCP_TRANSPORT || "http").toLowerCase();
    if (mode !== "stdio") {
      const targetUrl = process.env.MCP_HTTP_URL || `http://${process.env.MCP_HTTP_HOST || "127.0.0.1"}:${process.env.MCP_HTTP_PORT || 3081}/mcp`;
      const externalUp = await isExternalMcpReachable(targetUrl);
      if (!externalUp) {
        sharedDb = initDatabase();
        embeddedMcpHttp = await startMcpHttpServer({ db: sharedDb });
        mcpClient.httpUrl = embeddedMcpHttp.url;
        console.log(`Servidor MCP HTTP iniciado en ${embeddedMcpHttp.url}`);
      }
    }

    await mcpClient.connect();
    const tools = await mcpClient.listTools("STARTUP");
    const resources = await mcpClient.listResources("STARTUP");

    app.listen(PORT, HOST, async () => {
      const ai = await getAiStatus();
      console.log(`CyberGuard iniciado en http://${HOST === "127.0.0.1" ? "localhost" : HOST}:${PORT}`);
      console.log(`Proveedor IA activo: ${ai.activeLabel} (${ai.activeModel})`);
      console.log(`Cliente MCP conectado por ${mcpClient.transportMode} (${tools.length} tools, ${resources.resources.length} resources)`);
    });
  } catch (err) {
    console.error("Error al iniciar CyberGuard:", err);
    process.exit(1);
  }
}

process.on("SIGINT", async () => {
  await mcpClient.close();
  if (embeddedMcpHttp) await embeddedMcpHttp.close();
  if (sharedDb) sharedDb.close();
  process.exit(0);
});

start();
