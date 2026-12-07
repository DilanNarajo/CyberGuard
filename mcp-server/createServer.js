import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { existsSync, readdirSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  assertDefensiveOnly,
  classifyIpScope,
  detectPromptInjectionHint,
  isValidIPv4,
  normalizeDateBound,
  normalizeIncidentStatus,
  resolveWithinDir,
  sanitizeText
} from "./security.js";
import { analyzeLogContent } from "./logAnalyzer.js";
import { parseLogFileForImport, importEventsIntoDb } from "./logImporter.js";
import {
  DETECTION_RULES,
  formatRulesMarkdown,
  getRecommendationsForTypes,
  hydrateAlert,
  runDetectionRules
} from "./rulesEngine.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = join(__dirname, "..");
const LOGS_DIR = join(ROOT_DIR, "data", "logs");
const PLAYBOOKS_DIR = join(ROOT_DIR, "data", "playbooks");
const REPORTS_DIR = join(ROOT_DIR, "data", "reports");

if (!existsSync(LOGS_DIR)) mkdirSync(LOGS_DIR, { recursive: true });
if (!existsSync(PLAYBOOKS_DIR)) mkdirSync(PLAYBOOKS_DIR, { recursive: true });
if (!existsSync(REPORTS_DIR)) mkdirSync(REPORTS_DIR, { recursive: true });

const PLAYBOOK_TYPE_MAP = {
  "fuerza-bruta": "fuerza-bruta-ssh.md",
  "fuerza_bruta": "fuerza-bruta-ssh.md",
  "multiples-usuarios": "fuerza-bruta-ssh.md",
  "multiples_usuarios": "fuerza-bruta-ssh.md",
  "fuera-de-horario": "acceso-fuera-horario.md",
  "fuera_de_horario": "acceso-fuera-horario.md",
  "rutas-sensibles": "rutas-sensibles.md",
  "rutas_sensibles": "rutas-sensibles.md",
  "web-owasp": "ataques-web-owasp.md",
  "nist": "respuesta-incidentes-nist.md"
};

const SEV_WEIGHT = { CRITICA: 4, ALTA: 3, MEDIA: 2, BAJA: 1 };

function hydrateIncident(row) {
  let alertIds = [];
  try {
    alertIds = JSON.parse(row.alert_ids || "[]");
  } catch {
    alertIds = [];
  }
  return { ...row, alert_ids: alertIds };
}

export function getSocSummary(db) {
  const totalEvents = db.prepare("SELECT COUNT(*) AS c FROM security_events").get().c;
  const eventsBySeverity = db
    .prepare("SELECT severity, COUNT(*) AS count FROM security_events GROUP BY severity")
    .all();
  const eventsByType = db
    .prepare("SELECT event_type, COUNT(*) AS count FROM security_events GROUP BY event_type ORDER BY count DESC")
    .all();
  const incidentsByStatus = db
    .prepare("SELECT status, COUNT(*) AS count FROM incidents GROUP BY status")
    .all();
  const totalIncidents = db.prepare("SELECT COUNT(*) AS c FROM incidents").get().c;
  const openIncidents = db
    .prepare("SELECT COUNT(*) AS c FROM incidents WHERE status IN ('ABIERTO','EN_ANALISIS','EN_INVESTIGACION')")
    .get().c;
  const criticalAlerts = db
    .prepare("SELECT COUNT(*) AS c FROM alerts WHERE status = 'ABIERTA' AND severity IN ('CRITICA','ALTA')")
    .get().c;
  const activeAlerts = db
    .prepare("SELECT COUNT(*) AS c FROM alerts WHERE status = 'ABIERTA'")
    .get().c;
  const alertsBySeverity = db
    .prepare("SELECT severity, COUNT(*) AS count FROM alerts WHERE status = 'ABIERTA' GROUP BY severity")
    .all();

  const failedByHour = db
    .prepare(
      `SELECT substr(timestamp, 1, 13) || ':00' AS hour_key,
              substr(timestamp, 12, 2) || ':00' AS hour,
              SUM(CASE WHEN result = 'fallido' THEN 1 ELSE 0 END) AS fallidos,
              SUM(CASE WHEN result = 'exitoso' THEN 1 ELSE 0 END) AS exitosos
       FROM security_events
       GROUP BY hour_key
       ORDER BY hour_key ASC`
    )
    .all();

  const topSourceIps = db
    .prepare(
      `SELECT source_ip, COUNT(*) AS events,
              SUM(CASE WHEN severity IN ('CRITICA','ALTA') OR result = 'fallido' THEN 1 ELSE 0 END) AS high_risk_events
       FROM security_events
       GROUP BY source_ip
       ORDER BY high_risk_events DESC, events DESC
       LIMIT 8`
    )
    .all();

  const logFiles = readdirSync(LOGS_DIR).filter((f) => f.endsWith(".log") || f.endsWith(".csv"));
  const playbooks = readdirSync(PLAYBOOKS_DIR).filter((f) => f.endsWith(".md"));
  const reports = readdirSync(REPORTS_DIR).filter((f) => f.endsWith(".md"));

  return {
    generatedAt: new Date().toISOString(),
    posture: openIncidents > 0 || activeAlerts > 0 ? "ALERTA_ELEVADA" : "ESTABLE",
    kpis: {
      totalEvents,
      criticalAlerts,
      activeAlerts,
      totalIncidents,
      openIncidents,
      suspiciousIps: topSourceIps.filter((x) => x.high_risk_events > 0).length,
      logFilesCount: logFiles.length,
      playbooksCount: playbooks.length,
      reportsCount: reports.length
    },
    eventsBySeverity,
    alertsBySeverity,
    eventsByType,
    incidentsByStatus,
    failedByHour,
    topSourceIps,
    availableResources: {
      logs: logFiles,
      playbooks,
      reports
    }
  };
}

/**
 * Crea y configura una instancia del servidor MCP CyberGuard sobre una conexión SQLite compartida.
 */
export function createCyberGuardServer(db) {
  function logAudit(actor, action, target, result) {
    try {
      db.prepare(
        "INSERT INTO audit_log (timestamp, actor, action, target, result) VALUES (?, ?, ?, ?, ?)"
      ).run(new Date().toISOString(), actor, action, target, result);
    } catch (err) {
      console.error("[CyberGuard Audit Error]", err.message);
    }
  }

  const server = new McpServer({
    name: "cyberguard-soc-mcp",
    version: "2.0.0"
  });

  // ── MCP RESOURCES (solo lectura) ───────────────────────────────────────────

  server.resource(
    "reglas-deteccion",
    "cyber://reglas",
    {
      description: "Reglas de detección de CyberGuard con umbral, ventana temporal, severidad y playbook asociado",
      mimeType: "text/markdown"
    },
    async (uri) => {
      logAudit("MCP_RESOURCE", "READ_RESOURCE", uri.toString(), "OK");
      return {
        contents: [
          {
            uri: uri.toString(),
            mimeType: "text/markdown",
            text: formatRulesMarkdown()
          }
        ]
      };
    }
  );

  server.resource(
    "playbooks-por-tipo",
    new ResourceTemplate("cyber://playbooks/{tipo}", {
      list: async () => ({
        resources: Object.keys(PLAYBOOK_TYPE_MAP)
          .filter((k) => !k.includes("_"))
          .map((tipo) => ({
            uri: `cyber://playbooks/${tipo}`,
            name: `Playbook ${tipo}`,
            description: `Pasos defensivos de respuesta para incidentes de tipo ${tipo}`,
            mimeType: "text/markdown"
          }))
      })
    }),
    async (uri, { tipo }) => {
      const key = String(tipo).trim().toLowerCase();
      const mapped = PLAYBOOK_TYPE_MAP[key] || (key.endsWith(".md") ? key : `${key}.md`);
      const fullPath = resolveWithinDir(PLAYBOOKS_DIR, mapped, [".md"]);
      if (!existsSync(fullPath)) {
        throw new Error(`Playbook para tipo "${tipo}" no encontrado.`);
      }
      const text = readFileSync(fullPath, "utf-8");
      logAudit("MCP_RESOURCE", "READ_PLAYBOOK_TYPE", key, "OK");
      return {
        contents: [
          {
            uri: uri.toString(),
            mimeType: "text/markdown",
            text
          }
        ]
      };
    }
  );

  server.resource(
    "soc-resumen",
    "cyberguard://soc/resumen",
    {
      description: "Resumen JSON en tiempo real de indicadores KPI, alertas activas e intentos fallidos por hora",
      mimeType: "application/json"
    },
    async (uri) => {
      const summary = getSocSummary(db);
      logAudit("MCP_RESOURCE", "READ_RESOURCE", uri.toString(), "OK");
      return {
        contents: [
          {
            uri: uri.toString(),
            mimeType: "application/json",
            text: JSON.stringify(summary, null, 2)
          }
        ]
      };
    }
  );

  server.resource(
    "logs-seguridad",
    new ResourceTemplate("cyberguard://logs/{archivo}", {
      list: async () => {
        const files = readdirSync(LOGS_DIR).filter((f) => f.endsWith(".log") || f.endsWith(".csv"));
        return {
          resources: files.map((f) => ({
            uri: `cyberguard://logs/${f}`,
            name: f,
            description: `Archivo de log simulado del SOC (${f})`,
            mimeType: f.endsWith(".csv") ? "text/csv" : "text/plain"
          }))
        };
      }
    }),
    async (uri, { archivo }) => {
      const fullPath = resolveWithinDir(LOGS_DIR, String(archivo), [".log", ".csv"]);
      if (!existsSync(fullPath)) {
        throw new Error(`Archivo de log "${archivo}" no encontrado.`);
      }
      const text = readFileSync(fullPath, "utf-8");
      logAudit("MCP_RESOURCE", "READ_LOG", String(archivo), "OK");
      return {
        contents: [
          {
            uri: uri.toString(),
            mimeType: String(archivo).endsWith(".csv") ? "text/csv" : "text/plain",
            text
          }
        ]
      };
    }
  );

  server.resource(
    "playbooks-defensivos",
    new ResourceTemplate("cyberguard://playbooks/{archivo}", {
      list: async () => {
        const files = readdirSync(PLAYBOOKS_DIR).filter((f) => f.endsWith(".md"));
        return {
          resources: files.map((f) => ({
            uri: `cyberguard://playbooks/${f}`,
            name: f,
            description: `Playbook defensivo de respuesta a incidentes (${f})`,
            mimeType: "text/markdown"
          }))
        };
      }
    }),
    async (uri, { archivo }) => {
      const fullPath = resolveWithinDir(PLAYBOOKS_DIR, String(archivo), [".md"]);
      if (!existsSync(fullPath)) {
        throw new Error(`Playbook "${archivo}" no encontrado.`);
      }
      const text = readFileSync(fullPath, "utf-8");
      logAudit("MCP_RESOURCE", "READ_PLAYBOOK", String(archivo), "OK");
      return {
        contents: [
          {
            uri: uri.toString(),
            mimeType: "text/markdown",
            text
          }
        ]
      };
    }
  );

  server.resource(
    "reportes-seguridad",
    new ResourceTemplate("cyberguard://reportes/{archivo}", {
      list: async () => {
        const files = readdirSync(REPORTS_DIR).filter((f) => f.endsWith(".md"));
        return {
          resources: files.map((f) => ({
            uri: `cyberguard://reportes/${f}`,
            name: f,
            description: `Reporte ejecutivo de seguridad generado por CyberGuard (${f})`,
            mimeType: "text/markdown"
          }))
        };
      }
    }),
    async (uri, { archivo }) => {
      const fullPath = resolveWithinDir(REPORTS_DIR, String(archivo), [".md"]);
      if (!existsSync(fullPath)) {
        throw new Error(`Reporte "${archivo}" no encontrado.`);
      }
      const text = readFileSync(fullPath, "utf-8");
      logAudit("MCP_RESOURCE", "READ_REPORT", String(archivo), "OK");
      return {
        contents: [
          {
            uri: uri.toString(),
            mimeType: "text/markdown",
            text
          }
        ]
      };
    }
  );

  // ── MCP TOOLS (10 herramientas validadas con Zod) ──────────────────────────

  // TOOL 1: importar_logs
  server.tool(
    "importar_logs",
    "Normaliza y guarda los eventos de un archivo de log (.log o .csv) ubicado en data/logs/ dentro de la tabla security_events de SQLite.",
    {
      ruta: z.string().describe("Nombre del archivo dentro de data/logs/ (ej: eventos-simulados.csv, auth.log)"),
      tipo: z
        .enum(["auto", "csv", "auth", "web", "firewall"])
        .default("auto")
        .describe("Formato del log: auto, csv, auth, web o firewall")
    },
    async ({ ruta, tipo }) => {
      const fullPath = resolveWithinDir(LOGS_DIR, ruta, [".log", ".csv"]);
      if (!existsSync(fullPath)) {
        const available = readdirSync(LOGS_DIR).filter((f) => f.endsWith(".log") || f.endsWith(".csv"));
        throw new Error(`El archivo "${ruta}" no existe en data/logs/. Disponibles: ${available.join(", ")}`);
      }
      const parsed = parseLogFileForImport(fullPath, ruta, tipo);
      const summary = importEventsIntoDb(db, parsed);
      logAudit(
        "MCP_TOOL",
        "importar_logs",
        ruta,
        `OK - ${summary.insertedCount} insertados, ${summary.duplicatesSkipped} duplicados`
      );
      return {
        content: [{ type: "text", text: JSON.stringify({ file: ruta, ...summary }, null, 2) }]
      };
    }
  );

  // TOOL 2: buscar_eventos
  server.tool(
    "buscar_eventos",
    "Busca eventos normalizados en SQLite filtrando por IP, usuario, rango de fechas (desde/hasta), resultado (exitoso/fallido), severidad, tipo o palabra clave.",
    {
      ip: z.string().max(45).optional().describe("Dirección IPv4 origen"),
      ip_origen: z.string().max(45).optional().describe("Alias opcional para filtrar por IPv4 origen"),
      usuario: z.string().max(180).optional().describe("Nombre de usuario exacto o parcial"),
      desde: z.string().max(40).optional().describe("Inicio del rango (YYYY-MM-DD o ISO-8601)"),
      hasta: z.string().max(40).optional().describe("Fin del rango (YYYY-MM-DD o ISO-8601)"),
      resultado: z.enum(["exitoso", "fallido"]).optional().describe("Resultado del evento: exitoso o fallido"),
      severidad: z.enum(["CRITICA", "ALTA", "MEDIA", "BAJA"]).optional(),
      tipo_evento: z.string().max(60).optional(),
      busqueda: z.string().max(120).optional(),
      limite: z.number().int().min(1).max(200).default(40)
    },
    async ({ ip, ip_origen, usuario, desde, hasta, resultado, severidad, tipo_evento, busqueda, limite }) => {
      const where = ["1=1"];
      const params = [];

      const ipVal = (ip || ip_origen || "").trim();
      if (ipVal) {
        if (!isValidIPv4(ipVal)) throw new Error(`Dirección IPv4 inválida: "${ipVal}".`);
        where.push("source_ip = ?");
        params.push(ipVal);
      }
      if (usuario) {
        where.push("LOWER(COALESCE(username, '')) LIKE ?");
        params.push(`%${sanitizeText(usuario, 120).toLowerCase()}%`);
      }
      if (desde) {
        where.push("timestamp >= ?");
        params.push(normalizeDateBound(desde, false));
      }
      if (hasta) {
        where.push("timestamp <= ?");
        params.push(normalizeDateBound(hasta, true));
      }
      if (resultado) {
        where.push("result = ?");
        params.push(resultado);
      }
      if (severidad) {
        where.push("severity = ?");
        params.push(severidad);
      }
      if (tipo_evento) {
        where.push("UPPER(event_type) LIKE ?");
        params.push(`%${sanitizeText(tipo_evento, 60).toUpperCase()}%`);
      }
      if (busqueda) {
        where.push("(details LIKE ? OR COALESCE(username,'') LIKE ? OR target_host LIKE ? OR source_ip LIKE ?)");
        const q = `%${sanitizeText(busqueda, 120)}%`;
        params.push(q, q, q, q);
      }

      const sql = `SELECT * FROM security_events WHERE ${where.join(" AND ")} ORDER BY timestamp DESC, id DESC LIMIT ?`;
      params.push(limite);

      const events = db.prepare(sql).all(...params).map((e) => ({
        ...e,
        untrusted_payload_warning: detectPromptInjectionHint(`${e.username || ""} ${e.details}`)
      }));

      logAudit("MCP_TOOL", "buscar_eventos", `filtros=${where.length - 1}`, `OK - ${events.length} eventos`);
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                totalReturned: events.length,
                filtersApplied: { ip: ipVal || undefined, usuario, desde, hasta, resultado, severidad, tipo_evento, busqueda, limite },
                events
              },
              null,
              2
            )
          }
        ]
      };
    }
  );

  // TOOL 3: ejecutar_reglas
  server.tool(
    "ejecutar_reglas",
    "Aplica las reglas deterministas de detección (fuerza bruta en ventana de tiempo, múltiples usuarios, accesos fuera de horario y rutas sensibles) y crea las alertas nuevas en SQLite sin duplicarlas.",
    {
      desde: z.string().max(40).optional().describe("Fecha/hora inicial opcional (YYYY-MM-DD o ISO-8601)"),
      hasta: z.string().max(40).optional().describe("Fecha/hora final opcional (YYYY-MM-DD o ISO-8601)")
    },
    async ({ desde, hasta }) => {
      const result = runDetectionRules(db, { desde, hasta });
      logAudit(
        "MCP_TOOL",
        "ejecutar_reglas",
        `desde=${desde || "inicio"} hasta=${hasta || "actual"}`,
        `OK - ${result.newAlertsCount} alertas nuevas (${result.alerts.length} totales)`
      );
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }]
      };
    }
  );

  // TOOL 4: alertas_activas
  server.tool(
    "alertas_activas",
    "Devuelve las alertas de seguridad sin atender (estado ABIERTA) con su severidad, regla disparada, IP origen y los IDs de eventos que las respaldan.",
    {
      severidad: z.enum(["CRITICA", "ALTA", "MEDIA", "BAJA"]).optional().describe("Filtrar por severidad")
    },
    async ({ severidad }) => {
      const where = ["status = 'ABIERTA'"];
      const params = [];
      if (severidad) {
        where.push("severity = ?");
        params.push(severidad);
      }
      const rows = db
        .prepare(`SELECT * FROM alerts WHERE ${where.join(" AND ")} ORDER BY window_end DESC, id DESC`)
        .all(...params);

      const alerts = rows.map((row) => {
        const hydrated = hydrateAlert(row);
        const sampleEvents = hydrated.event_ids.length
          ? db
              .prepare(
                `SELECT id, timestamp, source_ip, username, service, result, details
                 FROM security_events WHERE id IN (${hydrated.event_ids.slice(0, 8).map(() => "?").join(",")})`
              )
              .all(...hydrated.event_ids.slice(0, 8))
          : [];
        return { ...hydrated, sampleEvents };
      });

      logAudit("MCP_TOOL", "alertas_activas", `severidad=${severidad || "TODAS"}`, `OK - ${alerts.length} activas`);
      return {
        content: [{ type: "text", text: JSON.stringify({ total: alerts.length, alerts }, null, 2) }]
      };
    }
  );

  // TOOL 5: crear_incidente
  server.tool(
    "crear_incidente",
    "Agrupa una o varias alertas existentes en un incidente de seguridad (ids_alertas + resumen) o registra un nuevo incidente manualmente en SQLite.",
    {
      ids_alertas: z
        .array(z.union([z.number().int(), z.string()]))
        .optional()
        .describe("Lista de IDs numéricos o códigos de alertas (ej: ['ALT-2026-002']) a agrupar"),
      resumen: z.string().min(5).max(1500).optional().describe("Resumen del analista o motivo del incidente"),
      titulo: z.string().min(5).max(160).optional(),
      categoria: z.string().min(3).max(80).optional(),
      severidad: z.enum(["CRITICA", "ALTA", "MEDIA", "BAJA"]).optional(),
      ip_origen: z.string().optional(),
      tactica_mitre: z.string().max(80).optional(),
      descripcion: z.string().min(10).max(1500).optional(),
      recomendacion: z.string().min(10).max(1500).optional()
    },
    async ({ ids_alertas, resumen, titulo, categoria, severidad, ip_origen, tactica_mitre, descripcion, recomendacion }) => {
      assertDefensiveOnly(`${resumen || ""} ${titulo || ""} ${descripcion || ""} ${recomendacion || ""}`);

      const matchedAlerts = [];
      if (ids_alertas && ids_alertas.length > 0) {
        for (const rawId of ids_alertas) {
          const key = String(rawId).trim();
          const row = /^\d+$/.test(key)
            ? db.prepare("SELECT * FROM alerts WHERE id = ?").get(Number(key))
            : db.prepare("SELECT * FROM alerts WHERE UPPER(code) = UPPER(?)").get(key);
          if (!row) {
            throw new Error(`No se encontró la alerta "${rawId}".`);
          }
          matchedAlerts.push(hydrateAlert(row));
        }
      }

      if (matchedAlerts.length === 0 && (!titulo || !descripcion)) {
        throw new Error("Debes enviar 'ids_alertas' junto con 'resumen', o los datos completos del incidente ('titulo', 'descripcion').");
      }

      let cleanIp = null;
      if (ip_origen && ip_origen.trim()) {
        if (!isValidIPv4(ip_origen.trim())) throw new Error(`IP origen inválida: "${ip_origen}".`);
        cleanIp = ip_origen.trim();
      } else if (matchedAlerts.length > 0) {
        cleanIp = matchedAlerts[0].source_ip;
      }

      const highestSev =
        severidad ||
        (matchedAlerts.length
          ? [...matchedAlerts].sort((a, b) => (SEV_WEIGHT[b.severity] || 0) - (SEV_WEIGHT[a.severity] || 0))[0].severity
          : "ALTA");

      const ruleTypes = [...new Set(matchedAlerts.map((a) => a.rule_name))];
      const firstRule = DETECTION_RULES.find((r) => r.name === ruleTypes[0]);

      const finalTitle = sanitizeText(
        titulo ||
          resumen?.slice(0, 120) ||
          `Incidente agrupado: ${ruleTypes.join(", ")} (${cleanIp || "múltiples IPs"})`,
        160
      );
      const finalCategory = sanitizeText(categoria || ruleTypes[0] || "Actividad Sospechosa", 80);
      const finalMitre = sanitizeText(tactica_mitre || firstRule?.mitre || "Por clasificar", 80);
      const finalDesc = sanitizeText(
        descripcion ||
          `${resumen || "Agrupación de alertas SOC."} Alertas incluidas: ${matchedAlerts
            .map((a) => `${a.code} [${a.rule_name}]`)
            .join(", ")}.`,
        1500
      );
      const recs = getRecommendationsForTypes(ruleTypes.length ? ruleTypes : [finalCategory]);
      const finalRec = sanitizeText(
        recomendacion || recs.map((r) => r.recommendation).join(" "),
        1500
      );

      const now = new Date().toISOString();
      const maxId = db.prepare("SELECT COALESCE(MAX(id), 0) AS m FROM incidents").get().m + 1;
      const code = `INC-2026-${String(maxId).padStart(3, "0")}`;
      const alertCodes = matchedAlerts.map((a) => a.code);

      const info = db
        .prepare(
          `INSERT INTO incidents
            (code, created_at, updated_at, title, category, severity, source_ip, status, mitre_tactic, description, recommendation, analyst_notes, alert_ids)
           VALUES (?, ?, ?, ?, ?, ?, ?, 'ABIERTO', ?, ?, ?, ?, ?)`
        )
        .run(
          code,
          now,
          now,
          finalTitle,
          finalCategory,
          highestSev,
          cleanIp,
          finalMitre,
          finalDesc,
          finalRec,
          matchedAlerts.length ? `Creado agrupando ${alertCodes.join(", ")}` : "Creado vía herramienta MCP crear_incidente",
          JSON.stringify(alertCodes)
        );

      for (const a of matchedAlerts) {
        db.prepare("UPDATE alerts SET status = 'AGRUPADA', incident_id = ? WHERE id = ?").run(
          info.lastInsertRowid,
          a.id
        );
      }

      const created = hydrateIncident(db.prepare("SELECT * FROM incidents WHERE id = ?").get(info.lastInsertRowid));
      logAudit("MCP_TOOL", "crear_incidente", code, `OK - Severidad ${highestSev} (${alertCodes.length} alertas)`);

      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                message: `Incidente ${code} registrado correctamente${alertCodes.length ? ` agrupando ${alertCodes.length} alerta(s)` : ""}.`,
                incident: created
              },
              null,
              2
            )
          }
        ]
      };
    }
  );

  // TOOL 6: actualizar_incidente
  server.tool(
    "actualizar_incidente",
    "Cambia el estado de un incidente (abierto, en análisis, cerrado o equivalentes) y guarda la nota del analista con fecha y hora.",
    {
      id: z.string().describe("Código del incidente (ej: INC-2026-002) o ID numérico"),
      estado: z.string().describe("Nuevo estado: abierto, en análisis, cerrado (o ABIERTO, EN_ANALISIS, CERRADO, EN_INVESTIGACION, CONTENIDO, RESUELTO, FALSO_POSITIVO)"),
      nota: z.string().max(1000).optional().describe("Nota defensiva de seguimiento del analista")
    },
    async ({ id, estado, nota }) => {
      if (nota) assertDefensiveOnly(nota);
      const normalizedStatus = normalizeIncidentStatus(estado);
      const key = id.trim();
      const existing = /^\d+$/.test(key)
        ? db.prepare("SELECT * FROM incidents WHERE id = ?").get(Number(key))
        : db.prepare("SELECT * FROM incidents WHERE UPPER(code) = UPPER(?)").get(key);

      if (!existing) {
        throw new Error(`No se encontró ningún incidente con identificador "${id}".`);
      }

      const now = new Date().toISOString();
      const mergedNotes = nota && nota.trim()
        ? `${existing.analyst_notes ? existing.analyst_notes + "\n" : ""}[${now.slice(0, 16)}] ${sanitizeText(nota, 800)}`
        : existing.analyst_notes;

      db.prepare("UPDATE incidents SET status = ?, updated_at = ?, analyst_notes = ? WHERE id = ?").run(
        normalizedStatus,
        now,
        mergedNotes,
        existing.id
      );

      if (normalizedStatus === "CERRADO" || normalizedStatus === "RESUELTO") {
        db.prepare("UPDATE alerts SET status = 'ATENDIDA' WHERE incident_id = ?").run(existing.id);
      }

      const updated = hydrateIncident(db.prepare("SELECT * FROM incidents WHERE id = ?").get(existing.id));
      logAudit("MCP_TOOL", "actualizar_incidente", existing.code, `OK - ${existing.status} -> ${normalizedStatus}`);

      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                message: `Incidente ${existing.code} actualizado de ${existing.status} a ${normalizedStatus}.`,
                incident: updated
              },
              null,
              2
            )
          }
        ]
      };
    }
  );

  // TOOL 7: reporte_seguridad
  server.tool(
    "reporte_seguridad",
    "Genera un reporte ejecutivo de seguridad en Markdown para un rango de fechas (desde/hasta) con resumen de alertas, incidentes y al menos una recomendación defensiva por cada tipo de incidente/alerta.",
    {
      desde: z.string().max(40).optional().describe("Inicio del periodo (YYYY-MM-DD o ISO-8601)"),
      hasta: z.string().max(40).optional().describe("Fin del periodo (YYYY-MM-DD o ISO-8601)"),
      titulo: z.string().max(120).default("Reporte Ejecutivo SOC CyberGuard"),
      incluir_logs: z.boolean().default(true)
    },
    async ({ desde, hasta, titulo, incluir_logs }) => {
      const startBound = desde ? normalizeDateBound(desde, false) : null;
      const endBound = hasta ? normalizeDateBound(hasta, true) : null;

      const evWhere = ["1=1"];
      const evParams = [];
      if (startBound) { evWhere.push("timestamp >= ?"); evParams.push(startBound); }
      if (endBound) { evWhere.push("timestamp <= ?"); evParams.push(endBound); }
      const totalEventsPeriod = db
        .prepare(`SELECT COUNT(*) AS c FROM security_events WHERE ${evWhere.join(" AND ")}`)
        .get(...evParams).c;
      const failedEventsPeriod = db
        .prepare(`SELECT COUNT(*) AS c FROM security_events WHERE ${evWhere.join(" AND ")} AND result = 'fallido'`)
        .get(...evParams).c;

      const alWhere = ["1=1"];
      const alParams = [];
      if (startBound) { alWhere.push("window_end >= ?"); alParams.push(startBound); }
      if (endBound) { alWhere.push("window_start <= ?"); alParams.push(endBound); }
      const periodAlerts = db
        .prepare(`SELECT * FROM alerts WHERE ${alWhere.join(" AND ")} ORDER BY window_end DESC`)
        .all(...alParams)
        .map(hydrateAlert);

      const incWhere = ["1=1"];
      const incParams = [];
      if (startBound) { incWhere.push("created_at >= ?"); incParams.push(startBound); }
      if (endBound) { incWhere.push("created_at <= ?"); incParams.push(endBound); }
      const periodIncidents = db
        .prepare(`SELECT * FROM incidents WHERE ${incWhere.join(" AND ")} ORDER BY created_at DESC`)
        .all(...incParams)
        .map(hydrateIncident);

      const detectedTypes = [
        ...periodAlerts.map((a) => a.rule_name),
        ...periodIncidents.map((i) => i.category)
      ];
      const recommendationsByType = getRecommendationsForTypes(detectedTypes);

      const topIpsPeriod = db
        .prepare(
          `SELECT source_ip, COUNT(*) AS events,
                  SUM(CASE WHEN result = 'fallido' THEN 1 ELSE 0 END) AS failed
           FROM security_events
           WHERE ${evWhere.join(" AND ")}
           GROUP BY source_ip
           ORDER BY failed DESC, events DESC
           LIMIT 6`
        )
        .all(...evParams);

      let logSection = "";
      if (incluir_logs) {
        const files = readdirSync(LOGS_DIR).filter((f) => f.endsWith(".log"));
        const bullets = [];
        for (const f of files) {
          const res = analyzeLogContent(readFileSync(join(LOGS_DIR, f), "utf-8"), f);
          bullets.push(
            `- **${f}**: ${res.totalLines} líneas analizadas, **${res.findingsCount} hallazgos** (Críticas: ${res.severityCounts.CRITICA}, Altas: ${res.severityCounts.ALTA}, Medias: ${res.severityCounts.MEDIA}).`
          );
        }
        logSection = `\n## 4. Resumen de Archivos de Log\n${bullets.join("\n")}\n`;
      }

      const now = new Date();
      const stamp = now.toISOString().replace(/[:.]/g, "-").slice(0, 19);
      const filename = `reporte-soc-${stamp}.md`;
      const reportPath = resolveWithinDir(REPORTS_DIR, filename, [".md"]);
      const periodLabel = desde || hasta ? `${desde || "inicio"} a ${hasta || "actual"}` : "Todo el historial";

      const md = `# ${sanitizeText(titulo, 120)}

**Periodo analizado:** ${periodLabel}  
**Fecha de generación:** ${now.toLocaleString("es-CO")}  
**Enfoque:** Monitoreo defensivo sobre entorno controlado (CyberGuard MCP)  

## 1. Indicadores del Periodo
| Métrica | Valor |
|---|---|
| Eventos analizados en el periodo | ${totalEventsPeriod} |
| Intentos fallidos en el periodo | ${failedEventsPeriod} |
| Alertas disparadas en el periodo | ${periodAlerts.length} |
| Incidentes en el periodo | ${periodIncidents.length} |

## 2. Alertas Detectadas (${periodAlerts.length})
${
  periodAlerts.length
    ? periodAlerts
        .map(
          (a) =>
            `- **${a.code}** [${a.severity} · ${a.status}] \`${a.rule_name}\` — IP: \`${a.source_ip}\` (${a.event_count} eventos): ${a.summary}`
        )
        .join("\n")
    : "_No se registraron alertas en el rango indicado._"
}

## 3. Incidentes del Periodo (${periodIncidents.length})
${
  periodIncidents.length
    ? periodIncidents
        .map(
          (i) =>
            `### [${i.code}] ${i.title}\n- **Categoría:** ${i.category} | **Severidad:** ${i.severity} | **Estado:** ${i.status} | **IP:** ${i.source_ip || "N/A"}\n- **MITRE ATT&CK:** ${i.mitre_tactic}\n- **Detalle:** ${i.description}\n- **Acción:** ${i.recommendation}`
        )
        .join("\n\n")
    : "_No se registraron incidentes en el rango indicado._"
}
${logSection}
## 5. Top IPs Observadas en el Periodo
${
  topIpsPeriod.length
    ? topIpsPeriod.map((ip) => `- \`${ip.source_ip}\`: ${ip.events} eventos (${ip.failed} fallidos)`).join("\n")
    : "_Sin registros._"
}

## 6. Recomendaciones Defensivas por Tipo de Incidente
${recommendationsByType.map((r, idx) => `${idx + 1}. **${r.type}:** ${r.recommendation}`).join("\n")}
`;

      writeFileSync(reportPath, md, "utf-8");
      const resourceUri = `cyberguard://reportes/${filename}`;
      logAudit("MCP_TOOL", "reporte_seguridad", filename, `OK - ${periodAlerts.length} alertas, ${periodIncidents.length} incidentes`);

      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                message: `Reporte generado y expuesto como Resource MCP: ${resourceUri}`,
                filename,
                resourceUri,
                period: { desde: startBound, hasta: endBound },
                counts: {
                  events: totalEventsPeriod,
                  failedEvents: failedEventsPeriod,
                  alerts: periodAlerts.length,
                  incidents: periodIncidents.length
                },
                recommendationsByType,
                markdown: md
              },
              null,
              2
            )
          }
        ]
      };
    }
  );

  // TOOL 8: analizar_logs
  server.tool(
    "analizar_logs",
    "Analiza directamente un archivo .log/.csv en data/logs/ o texto pegado para identificar patrones de fuerza bruta SSH, SQLi, XSS, path traversal y escaneo de puertos.",
    {
      archivo: z.string().optional().describe("Nombre del archivo en data/logs/ (ej: auth.log, web-access.log, firewall.log)"),
      contenido_personalizado: z.string().max(50000).optional().describe("Líneas de log simuladas para analizar")
    },
    async ({ archivo, contenido_personalizado }) => {
      let raw = "";
      let sourceLabel = "";

      if (contenido_personalizado && contenido_personalizado.trim().length > 0) {
        assertDefensiveOnly(contenido_personalizado);
        raw = contenido_personalizado;
        sourceLabel = archivo ? sanitizeText(archivo, 60) : "log-personalizado.log";
      } else if (archivo) {
        const fullPath = resolveWithinDir(LOGS_DIR, archivo, [".log", ".csv"]);
        if (!existsSync(fullPath)) {
          throw new Error(
            `El archivo "${archivo}" no existe. Disponibles: ${readdirSync(LOGS_DIR)
              .filter((f) => f.endsWith(".log") || f.endsWith(".csv"))
              .join(", ")}`
          );
        }
        raw = readFileSync(fullPath, "utf-8");
        sourceLabel = archivo;
      } else {
        const files = readdirSync(LOGS_DIR).filter((f) => f.endsWith(".log"));
        raw = files.map((f) => readFileSync(join(LOGS_DIR, f), "utf-8")).join("\n");
        sourceLabel = `todos-los-logs (${files.join(", ")})`;
      }

      const analysis = analyzeLogContent(raw, sourceLabel);
      logAudit("MCP_TOOL", "analizar_logs", sourceLabel, `OK - ${analysis.findingsCount} hallazgos en ${analysis.totalLines} líneas`);
      return {
        content: [{ type: "text", text: JSON.stringify(analysis, null, 2) }]
      };
    }
  );

  // TOOL 9: consultar_ip
  server.tool(
    "consultar_ip",
    "Consulta inteligencia defensiva de una IPv4: valida formato, clasifica ámbito RFC 5737/privado/público, cruza eventos, alertas e incidentes en SQLite y consulta OSINT público (ip-api.com) solo para IPs públicas.",
    {
      ip: z.string().describe("Dirección IPv4 a consultar (ej: 203.0.113.45, 192.0.2.88)")
    },
    async ({ ip }) => {
      const cleanIp = ip.trim();
      if (!isValidIPv4(cleanIp)) {
        throw new Error(`Formato de dirección IP inválido: "${ip}". Ingrese una dirección IPv4 válida (ej: 203.0.113.45).`);
      }

      const scopeInfo = classifyIpScope(cleanIp);
      const localIntel = db.prepare("SELECT * FROM ip_reputation WHERE ip = ?").get(cleanIp) || null;
      const relatedEvents = db
        .prepare("SELECT id, timestamp, source_ip, event_type, severity, username, service, result, details FROM security_events WHERE source_ip = ? ORDER BY timestamp DESC LIMIT 8")
        .all(cleanIp);
      const relatedAlerts = db
        .prepare("SELECT * FROM alerts WHERE source_ip = ? ORDER BY window_end DESC LIMIT 10")
        .all(cleanIp)
        .map(hydrateAlert);
      const relatedIncidents = db
        .prepare("SELECT * FROM incidents WHERE source_ip = ? ORDER BY created_at DESC LIMIT 10")
        .all(cleanIp)
        .map(hydrateIncident);

      let externalOsint = null;
      if (scopeInfo.routable) {
        try {
          const res = await fetch(
            `http://ip-api.com/json/${encodeURIComponent(cleanIp)}?fields=status,message,country,regionName,city,isp,org,as,proxy,hosting,query`,
            { signal: AbortSignal.timeout(3500) }
          );
          if (res.ok) {
            const data = await res.json();
            if (data.status === "success") {
              externalOsint = {
                provider: "ip-api.com (OSINT público autorizado)",
                country: data.country,
                region: data.regionName,
                city: data.city,
                isp: data.isp,
                org: data.org,
                asn: data.as,
                isProxyOrVpn: Boolean(data.proxy),
                isHostingProvider: Boolean(data.hosting)
              };
            }
          }
        } catch {
          externalOsint = {
            provider: "ip-api.com",
            unavailable: true,
            note: "No fue posible consultar la API externa; se utiliza inteligencia local."
          };
        }
      }

      let riskScore = localIntel ? localIntel.risk_score : 15;
      if (!localIntel && relatedEvents.length > 0) {
        const crit = relatedEvents.filter((e) => e.severity === "CRITICA").length;
        const high = relatedEvents.filter((e) => e.severity === "ALTA").length;
        riskScore = Math.min(98, 20 + crit * 25 + high * 15 + relatedEvents.length * 4);
      }
      if (externalOsint?.isProxyOrVpn) riskScore = Math.min(99, riskScore + 15);

      const riskLevel = riskScore >= 80 ? "CRITICO" : riskScore >= 60 ? "ALTO" : riskScore >= 35 ? "MEDIO" : "BAJO";
      const recommendation =
        riskScore >= 75
          ? "Aplicar bloqueo preventivo en firewall/WAF, agrupar alertas en incidente y auditar posibles accesos exitosos."
          : riskScore >= 40
          ? "Mantener bajo vigilancia activa y aplicar rate-limiting si aumenta la frecuencia."
          : "Sin indicadores críticos en el entorno local. Mantener monitoreo rutinario.";

      const payload = {
        ip: cleanIp,
        checkedAt: new Date().toISOString(),
        networkScope: scopeInfo,
        riskAssessment: { score: riskScore, level: riskLevel },
        localIntelligence: localIntel,
        externalOsint,
        localActivity: {
          eventsCount: relatedEvents.length,
          alertsCount: relatedAlerts.length,
          incidentsCount: relatedIncidents.length,
          alerts: relatedAlerts,
          incidents: relatedIncidents,
          events: relatedEvents
        },
        defensiveRecommendation: recommendation
      };

      logAudit("MCP_TOOL", "consultar_ip", cleanIp, `OK - Riesgo ${riskLevel} (${riskScore}/100)`);
      return {
        content: [{ type: "text", text: JSON.stringify(payload, null, 2) }]
      };
    }
  );

  // TOOL 10: listar_incidentes
  server.tool(
    "listar_incidentes",
    "Lista los incidentes registrados en SQLite con opción de filtrar por estado o severidad.",
    {
      estado: z.string().optional(),
      severidad: z.enum(["CRITICA", "ALTA", "MEDIA", "BAJA"]).optional()
    },
    async ({ estado, severidad }) => {
      const where = ["1=1"];
      const params = [];
      if (estado) {
        where.push("status = ?");
        params.push(normalizeIncidentStatus(estado));
      }
      if (severidad) {
        where.push("severity = ?");
        params.push(severidad);
      }
      const incidents = db
        .prepare(`SELECT * FROM incidents WHERE ${where.join(" AND ")} ORDER BY created_at DESC, id DESC`)
        .all(...params)
        .map(hydrateIncident);

      logAudit("MCP_TOOL", "listar_incidentes", `estado=${estado || "TODOS"}`, `OK - ${incidents.length} incidentes`);
      return {
        content: [{ type: "text", text: JSON.stringify({ total: incidents.length, incidents }, null, 2) }]
      };
    }
  );

  // ── MCP PROMPTS (4 plantillas) ─────────────────────────────────────────────

  server.prompt(
    "explicar_alerta",
    "Explica en lenguaje claro qué ocurrió en una alerta específica, los eventos que la respaldan y el playbook aplicable",
    { id: z.string().describe("Código (ej: ALT-2026-002) o ID numérico de la alerta") },
    async ({ id }) => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: `Consulta la alerta '${id}' usando alertas_activas y buscar_eventos, lee el recurso cyber://reglas y el playbook correspondiente en cyber://playbooks/{tipo}, y explica qué pasó, qué eventos la respaldan y qué medidas defensivas tomar.`
          }
        }
      ]
    })
  );

  server.prompt(
    "informe_gerencial",
    "Genera un informe gerencial defensivo del periodo usando reporte_seguridad y las alertas e incidentes registrados",
    {
      desde: z.string().optional().describe("Fecha inicial (YYYY-MM-DD)"),
      hasta: z.string().optional().describe("Fecha final (YYYY-MM-DD)")
    },
    async ({ desde, hasta }) => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: `Genera un informe gerencial defensivo usando reporte_seguridad${desde ? ` desde=${desde}` : ""}${hasta ? ` hasta=${hasta}` : ""}, resume la postura del SOC y entrega recomendaciones priorizadas por tipo de incidente.`
          }
        }
      ]
    })
  );

  server.prompt(
    "auditoria_soc_diaria",
    "Plantilla de auditoría defensiva completa usando las herramientas y reglas de CyberGuard",
    {},
    async () => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: "Ejecuta una auditoría defensiva del SOC CyberGuard: 1) corre ejecutar_reglas, 2) revisa alertas_activas y listar_incidentes, 3) investiga la IP de mayor riesgo con consultar_ip, y 4) entrega un resumen ejecutivo con fuentes citadas y recomendaciones preventivas."
          }
        }
      ]
    })
  );

  server.prompt(
    "investigar_ip_sospechosa",
    "Investiga una dirección IP y correlaciona su actividad con las reglas y playbooks defensivos",
    { ip: z.string().describe("Dirección IPv4 a investigar") },
    async ({ ip }) => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: `Investiga de forma defensiva la dirección IP ${ip} usando consultar_ip y buscar_eventos. Indica su nivel de riesgo, eventos y alertas asociadas, y qué playbook de cyber://playbooks/{tipo} aplicar.`
          }
        }
      ]
    })
  );

  return server;
}
