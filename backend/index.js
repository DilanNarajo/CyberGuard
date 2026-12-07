import "dotenv/config";
import express from "express";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { mcpClient } from "./mcpClient.js";
import { getAiStatus, runAiChat, updateAiConfig } from "./aiAgent.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const FRONTEND_DIR = join(__dirname, "..", "web", "dist");
const PORT = Number(process.env.PORT || 3080);
// Solo localhost por defecto: la API no tiene login, no debe quedar expuesta a la red.
const HOST = process.env.HOST || "127.0.0.1";

const app = express();
// Sin CORS: el frontend se sirve desde este mismo origen, así otros sitios no pueden llamar la API.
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

// Servir interfaz gráfica propia CyberGuard SOC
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
    const [summaryRes, incidentsRes, eventsRes] = await Promise.all([
      mcpClient.readResource("cyberguard://soc/resumen", "DASHBOARD"),
      mcpClient.callTool("listar_incidentes", {}, "DASHBOARD"),
      mcpClient.callTool("consultar_eventos", { limite: 12 }, "DASHBOARD")
    ]);
    res.json({
      summary: JSON.parse(summaryRes.text),
      incidents: incidentsRes.data.incidents || [],
      recentEvents: eventsRes.data.events || []
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/* ── EVENTOS & CORRELACIÓN DE PATRONES ── */
app.get("/api/events", async (req, res) => {
  try {
    const args = {};
    if (req.query.severidad) args.severidad = String(req.query.severidad);
    if (req.query.tipo_evento) args.tipo_evento = String(req.query.tipo_evento);
    if (req.query.ip_origen) args.ip_origen = String(req.query.ip_origen);
    if (req.query.estado) args.estado = String(req.query.estado);
    if (req.query.busqueda) args.busqueda = String(req.query.busqueda);
    if (req.query.limite) args.limite = Number(req.query.limite);

    const out = await mcpClient.callTool("consultar_eventos", args, "USER_ACTION");
    res.json(out.data);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.get("/api/patterns", async (req, res) => {
  try {
    const umbral = Number(req.query.umbral || 3);
    const out = await mcpClient.callTool(
      "detectar_patrones_sospechosos",
      { umbral_intentos: umbral },
      "USER_ACTION"
    );
    res.json(out.data);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

/* ── LOGS (Resource Read + Tool Analyze) ── */
app.get("/api/logs/:archivo", async (req, res) => {
  try {
    const archivo = req.params.archivo;
    const resource = await mcpClient.readResource(`cyberguard://logs/${archivo}`, "USER_ACTION");
    res.json(resource);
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
    const out = await mcpClient.callTool("registrar_incidente", req.body || {}, "USER_ACTION");
    res.status(201).json(out.data);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.patch("/api/incidents/:code", async (req, res) => {
  try {
    const { nuevo_estado, notas_analista } = req.body || {};
    const out = await mcpClient.callTool(
      "actualizar_estado_incidente",
      {
        codigo_o_id: req.params.code,
        nuevo_estado,
        notas_analista
      },
      "USER_ACTION"
    );
    res.json(out.data);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

/* ── PLAYBOOKS Y REPORTES (MCP RESOURCES + TOOL) ── */
app.get("/api/resources/read", async (req, res) => {
  try {
    const uri = String(req.query.uri || "");
    if (!uri.startsWith("cyberguard://")) {
      return res.status(400).json({ error: "URI de recurso inválida. Debe iniciar con cyberguard://" });
    }
    const resource = await mcpClient.readResource(uri, "USER_ACTION");
    res.json(resource);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post("/api/reports/generate", async (req, res) => {
  try {
    const { titulo, incluir_logs } = req.body || {};
    const out = await mcpClient.callTool(
      "generar_reporte_seguridad",
      {
        titulo: titulo || "Reporte Ejecutivo SOC CyberGuard",
        incluir_logs: incluir_logs !== false
      },
      "USER_ACTION"
    );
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
    // Solo se aceptan proveedor y modelo; llaves y URLs se configuran exclusivamente en .env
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

// Fallback SPA
app.get("*", (_req, res) => {
  res.sendFile(join(FRONTEND_DIR, "index.html"));
});

async function start() {
  try {
    await mcpClient.connect();
    const tools = await mcpClient.listTools("STARTUP");
    const resources = await mcpClient.listResources("STARTUP");
    app.listen(PORT, HOST, async () => {
      const ai = await getAiStatus();
      console.log(`CyberGuard iniciado en http://${HOST === "127.0.0.1" ? "localhost" : HOST}:${PORT}`);
      console.log(`Proveedor IA activo: ${ai.activeLabel} (${ai.activeModel})`);
      console.log(`Cliente MCP conectado (${tools.length} tools, ${resources.resources.length} resources)`);
    });
  } catch (err) {
    console.error("Error al iniciar CyberGuard:", err);
    process.exit(1);
  }
}

process.on("SIGINT", async () => {
  await mcpClient.close();
  process.exit(0);
});

start();
