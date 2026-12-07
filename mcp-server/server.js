import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { existsSync, readdirSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { initDatabase } from "../data/seed.js";
import {
  assertDefensiveOnly,
  classifyIpScope,
  isValidIPv4,
  resolveWithinDir,
  sanitizeText
} from "./security.js";
import { analyzeLogContent } from "./logAnalyzer.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = join(__dirname, "..");
const LOGS_DIR = join(ROOT_DIR, "data", "logs");
const PLAYBOOKS_DIR = join(ROOT_DIR, "data", "playbooks");
const REPORTS_DIR = join(ROOT_DIR, "data", "reports");

if (!existsSync(LOGS_DIR)) mkdirSync(LOGS_DIR, { recursive: true });
if (!existsSync(PLAYBOOKS_DIR)) mkdirSync(PLAYBOOKS_DIR, { recursive: true });
if (!existsSync(REPORTS_DIR)) mkdirSync(REPORTS_DIR, { recursive: true });

const db = initDatabase();

function logAudit(actor, action, target, result) {
  try {
    db.prepare(
      `INSERT INTO audit_log (timestamp, actor, action, target, result) VALUES (?, ?, ?, ?, ?)`
    ).run(new Date().toISOString(), actor, action, target, result);
  } catch (err) {
    console.error("[CyberGuard Audit Error]", err.message);
  }
}

function getSocSummary() {
  const totalEvents = db.prepare("SELECT COUNT(*) AS c FROM security_events").get().c;
  const eventsBySeverity = db
    .prepare("SELECT severity, COUNT(*) AS count FROM security_events GROUP BY severity")
    .all();
  const eventsByType = db
    .prepare(
      "SELECT event_type, COUNT(*) AS count FROM security_events GROUP BY event_type ORDER BY count DESC"
    )
    .all();
  const incidentsByStatus = db
    .prepare("SELECT status, COUNT(*) AS count FROM incidents GROUP BY status")
    .all();
  const totalIncidents = db.prepare("SELECT COUNT(*) AS c FROM incidents").get().c;
  const openIncidents = db
    .prepare("SELECT COUNT(*) AS c FROM incidents WHERE status IN ('ABIERTO','EN_INVESTIGACION')")
    .get().c;
  const criticalAlerts = db
    .prepare("SELECT COUNT(*) AS c FROM security_events WHERE severity = 'CRITICA'")
    .get().c;
  const topSourceIps = db
    .prepare(
      `SELECT source_ip, COUNT(*) AS events,
              SUM(CASE WHEN severity IN ('CRITICA','ALTA') THEN 1 ELSE 0 END) AS high_risk_events
       FROM security_events
       GROUP BY source_ip
       ORDER BY high_risk_events DESC, events DESC
       LIMIT 8`
    )
    .all();
  const logFiles = readdirSync(LOGS_DIR).filter((f) => f.endsWith(".log"));
  const playbooks = readdirSync(PLAYBOOKS_DIR).filter((f) => f.endsWith(".md"));
  const reports = readdirSync(REPORTS_DIR).filter((f) => f.endsWith(".md"));

  return {
    generatedAt: new Date().toISOString(),
    posture: openIncidents > 0 || criticalAlerts > 0 ? "ALERTA_ELEVADA" : "ESTABLE",
    kpis: {
      totalEvents,
      criticalAlerts,
      totalIncidents,
      openIncidents,
      suspiciousIps: topSourceIps.filter((x) => x.high_risk_events > 0).length,
      logFilesCount: logFiles.length,
      playbooksCount: playbooks.length,
      reportsCount: reports.length
    },
    eventsBySeverity,
    eventsByType,
    incidentsByStatus,
    topSourceIps,
    availableResources: {
      logs: logFiles,
      playbooks,
      reports
    }
  };
}

const server = new McpServer({
  name: "cyberguard-soc-mcp",
  version: "1.0.0"
});

// MCP Resources: logs, playbooks, reportes y resumen SOC

server.resource(
  "soc-resumen",
  "cyberguard://soc/resumen",
  {
    description: "Resumen JSON en tiempo real de indicadores KPI, alertas y estado del SOC CyberGuard",
    mimeType: "application/json"
  },
  async (uri) => {
    const summary = getSocSummary();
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
      const files = readdirSync(LOGS_DIR).filter((f) => f.endsWith(".log"));
      return {
        resources: files.map((f) => ({
          uri: `cyberguard://logs/${f}`,
          name: f,
          description: `Archivo de log defensivo del SOC (${f})`,
          mimeType: "text/plain"
        }))
      };
    }
  }),
  async (uri, { archivo }) => {
    const fullPath = resolveWithinDir(LOGS_DIR, String(archivo), [".log"]);
    if (!existsSync(fullPath)) {
      throw new Error(`Archivo de log "${archivo}" no encontrado.`);
    }
    const text = readFileSync(fullPath, "utf-8");
    logAudit("MCP_RESOURCE", "READ_LOG", String(archivo), "OK");
    return {
      contents: [
        {
          uri: uri.toString(),
          mimeType: "text/plain",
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

// MCP Tools: operaciones defensivas sobre SQLite, logs y consulta de IP

// TOOL 1: analizar_logs
server.tool(
  "analizar_logs",
  "Lee y analiza un archivo de log de seguridad (auth.log, web-access.log, firewall.log) o texto de log personalizado para detectar fuerza bruta, SQLi, XSS, path traversal, escaneo de puertos y escalación de privilegios.",
  {
    archivo: z
      .string()
      .optional()
      .describe("Nombre del archivo en data/logs/ (ej: auth.log, web-access.log, firewall.log)"),
    contenido_personalizado: z
      .string()
      .max(50000)
      .optional()
      .describe("Opcional: líneas de log simuladas para analizar directamente sin archivo")
  },
  async ({ archivo, contenido_personalizado }) => {
    let raw = "";
    let sourceLabel = "";

    if (contenido_personalizado && contenido_personalizado.trim().length > 0) {
      assertDefensiveOnly(contenido_personalizado);
      raw = contenido_personalizado;
      sourceLabel = archivo ? sanitizeText(archivo, 60) : "log-personalizado.log";
    } else if (archivo) {
      const fullPath = resolveWithinDir(LOGS_DIR, archivo, [".log"]);
      if (!existsSync(fullPath)) {
        throw new Error(
          `El archivo "${archivo}" no existe. Archivos disponibles: ${readdirSync(LOGS_DIR)
            .filter((f) => f.endsWith(".log"))
            .join(", ")}`
        );
      }
      raw = readFileSync(fullPath, "utf-8");
      sourceLabel = archivo;
    } else {
      // Analiza todos los archivos .log si no se especificó ninguno
      const files = readdirSync(LOGS_DIR).filter((f) => f.endsWith(".log"));
      const combined = files
        .map((f) => readFileSync(join(LOGS_DIR, f), "utf-8"))
        .join("\n");
      raw = combined;
      sourceLabel = `todos-los-logs (${files.join(", ")})`;
    }

    const analysis = analyzeLogContent(raw, sourceLabel);
    logAudit(
      "MCP_TOOL",
      "analizar_logs",
      sourceLabel,
      `OK - ${analysis.findingsCount} hallazgos en ${analysis.totalLines} líneas`
    );

    return {
      content: [{ type: "text", text: JSON.stringify(analysis, null, 2) }]
    };
  }
);

// TOOL 2: consultar_eventos
server.tool(
  "consultar_eventos",
  "Consulta registros de eventos de seguridad almacenados en la base de datos SQLite con filtros seguros por severidad, tipo de evento, IP origen, estado o palabra clave.",
  {
    severidad: z.enum(["CRITICA", "ALTA", "MEDIA", "BAJA"]).optional(),
    tipo_evento: z.string().max(60).optional(),
    ip_origen: z.string().max(45).optional(),
    estado: z.enum(["NUEVO", "ANALIZADO", "CORRELACIONADO", "DESCARTADO"]).optional(),
    busqueda: z.string().max(100).optional(),
    limite: z.number().int().min(1).max(100).default(30)
  },
  async ({ severidad, tipo_evento, ip_origen, estado, busqueda, limite }) => {
    const where = ["1=1"];
    const params = [];

    if (severidad) {
      where.push("severity = ?");
      params.push(severidad);
    }
    if (tipo_evento) {
      where.push("UPPER(event_type) LIKE ?");
      params.push(`%${sanitizeText(tipo_evento, 60).toUpperCase()}%`);
    }
    if (ip_origen) {
      const trimmed = ip_origen.trim();
      if (!isValidIPv4(trimmed)) {
        throw new Error(`Dirección IPv4 inválida: "${ip_origen}".`);
      }
      where.push("source_ip = ?");
      params.push(trimmed);
    }
    if (estado) {
      where.push("status = ?");
      params.push(estado);
    }
    if (busqueda) {
      where.push("(details LIKE ? OR username LIKE ? OR target_host LIKE ? OR source_ip LIKE ?)");
      const q = `%${sanitizeText(busqueda, 100)}%`;
      params.push(q, q, q, q);
    }

    const sql = `SELECT * FROM security_events WHERE ${where.join(" AND ")} ORDER BY timestamp DESC, id DESC LIMIT ?`;
    params.push(limite);

    const events = db.prepare(sql).all(...params);
    const summary = getSocSummary();
    logAudit("MCP_TOOL", "consultar_eventos", `filtros=${where.length - 1}`, `OK - ${events.length} eventos`);

    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              totalReturned: events.length,
              filtersApplied: { severidad, tipo_evento, ip_origen, estado, busqueda, limite },
              summary: summary.kpis,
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

// TOOL 3: detectar_patrones_sospechosos
server.tool(
  "detectar_patrones_sospechosos",
  "Ejecuta correlación defensiva sobre la base de datos SQLite y todos los archivos de log para detectar intentos repetidos de autenticación fallida, ataques web OWASP, escalación de privilegios y tráfico saliente anómalo.",
  {
    umbral_intentos: z
      .number()
      .int()
      .min(2)
      .max(50)
      .default(3)
      .describe("Número mínimo de eventos de una misma IP para marcarla como patrón repetitivo")
  },
  async ({ umbral_intentos }) => {
    const repeatedIps = db
      .prepare(
        `SELECT source_ip,
                COUNT(*) AS total_events,
                GROUP_CONCAT(DISTINCT event_type) AS event_types,
                MAX(severity) AS max_severity,
                MAX(timestamp) AS last_seen
         FROM security_events
         WHERE severity IN ('CRITICA','ALTA','MEDIA')
         GROUP BY source_ip
         HAVING COUNT(*) >= ?
         ORDER BY total_events DESC`
      )
      .all(umbral_intentos);

    const criticalUnhandled = db
      .prepare(
        `SELECT * FROM security_events
         WHERE severity = 'CRITICA' AND status = 'NUEVO'
         ORDER BY timestamp DESC`
      )
      .all();

    // Analizar todos los archivos .log en disco
    const logFiles = readdirSync(LOGS_DIR).filter((f) => f.endsWith(".log"));
    const logFindings = [];
    for (const file of logFiles) {
      const content = readFileSync(join(LOGS_DIR, file), "utf-8");
      const res = analyzeLogContent(content, file);
      for (const f of res.findings) {
        logFindings.push({ ...f, logFile: file });
      }
    }

    const recommendations = [
      "Bloquear temporalmente las IPs con ≥5 intentos fallidos de SSH mediante Fail2Ban y exigir autenticación por llave SSH.",
      "Auditar de inmediato la cuenta interna 'intern01' (intento de sudo /etc/shadow) y aislar preventivamente el host 10.0.1.44 (egreso bloqueado a puerto 4444).",
      "Verificar reglas WAF activas y consultas SQL parametrizadas frente a sondas sqlmap/Nikto registradas en web-access.log.",
      "Aplicar rate-limiting en /api/auth/login para mitigar ráfagas HTTP 401."
    ];

    const result = {
      executedAt: new Date().toISOString(),
      umbralIntentos: umbral_intentos,
      dbPatterns: {
        repeatedOffenderIps: repeatedIps,
        criticalUnhandledEvents: criticalUnhandled
      },
      logCorrelation: {
        filesScanned: logFiles,
        totalFindings: logFindings.length,
        findings: logFindings
      },
      defensiveRecommendations: recommendations
    };

    logAudit(
      "MCP_TOOL",
      "detectar_patrones_sospechosos",
      `umbral=${umbral_intentos}`,
      `OK - ${repeatedIps.length} IPs repetitivas, ${logFindings.length} hallazgos en logs`
    );

    return {
      content: [{ type: "text", text: JSON.stringify(result, null, 2) }]
    };
  }
);

// TOOL 4: consultar_ip
server.tool(
  "consultar_ip",
  "Consulta inteligencia defensiva asociada a una dirección IPv4: valida el formato, clasifica si es interna/simulada/pública, cruza eventos e incidentes en SQLite y consulta geolocalización/ASN mediante fuente OSINT pública autorizada (ip-api.com) cuando es IP pública.",
  {
    ip: z.string().describe("Dirección IPv4 a consultar (ej: 203.0.113.45, 185.220.101.45, 8.8.8.8)")
  },
  async ({ ip }) => {
    const cleanIp = ip.trim();
    if (!isValidIPv4(cleanIp)) {
      throw new Error(
        `Formato de dirección IP inválido: "${ip}". Ingrese una dirección IPv4 válida (ej: 203.0.113.45).`
      );
    }

    const scopeInfo = classifyIpScope(cleanIp);
    const localIntel = db.prepare("SELECT * FROM ip_reputation WHERE ip = ?").get(cleanIp) || null;
    const relatedEvents = db
      .prepare("SELECT * FROM security_events WHERE source_ip = ? ORDER BY timestamp DESC LIMIT 20")
      .all(cleanIp);
    const relatedIncidents = db
      .prepare("SELECT * FROM incidents WHERE source_ip = ? ORDER BY created_at DESC LIMIT 10")
      .all(cleanIp);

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
      } catch (err) {
        externalOsint = {
          provider: "ip-api.com",
          unavailable: true,
          note: "No fue posible consultar la API externa (sin conexión o timeout); se utiliza inteligencia local."
        };
      }
    }

    // Cálculo de puntaje de riesgo defensivo
    let riskScore = localIntel ? localIntel.risk_score : 15;
    if (!localIntel && relatedEvents.length > 0) {
      const crit = relatedEvents.filter((e) => e.severity === "CRITICA").length;
      const high = relatedEvents.filter((e) => e.severity === "ALTA").length;
      riskScore = Math.min(98, 20 + crit * 25 + high * 15 + relatedEvents.length * 4);
    }
    if (externalOsint?.isProxyOrVpn) riskScore = Math.min(99, riskScore + 15);

    const riskLevel =
      riskScore >= 80 ? "CRITICO" : riskScore >= 60 ? "ALTO" : riskScore >= 35 ? "MEDIO" : "BAJO";

    const recommendation =
      riskScore >= 75
        ? "Se recomienda bloqueo preventivo en firewall/WAF, apertura o seguimiento de incidente y revisión de logs de acceso exitosos desde esta IP."
        : riskScore >= 40
        ? "Mantener bajo vigilancia activa en SIEM y aplicar rate-limiting si aumenta la frecuencia."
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
        incidentsCount: relatedIncidents.length,
        events: relatedEvents,
        incidents: relatedIncidents
      },
      defensiveRecommendation: recommendation
    };

    logAudit("MCP_TOOL", "consultar_ip", cleanIp, `OK - Riesgo ${riskLevel} (${riskScore}/100)`);

    return {
      content: [{ type: "text", text: JSON.stringify(payload, null, 2) }]
    };
  }
);

// TOOL 5: listar_incidentes
server.tool(
  "listar_incidentes",
  "Lista los incidentes de seguridad registrados en SQLite con opción de filtrar por estado o severidad.",
  {
    estado: z
      .enum(["ABIERTO", "EN_INVESTIGACION", "CONTENIDO", "RESUELTO", "FALSO_POSITIVO"])
      .optional(),
    severidad: z.enum(["CRITICA", "ALTA", "MEDIA", "BAJA"]).optional()
  },
  async ({ estado, severidad }) => {
    const where = ["1=1"];
    const params = [];
    if (estado) {
      where.push("status = ?");
      params.push(estado);
    }
    if (severidad) {
      where.push("severity = ?");
      params.push(severidad);
    }
    const incidents = db
      .prepare(`SELECT * FROM incidents WHERE ${where.join(" AND ")} ORDER BY created_at DESC, id DESC`)
      .all(...params);
    logAudit("MCP_TOOL", "listar_incidentes", `estado=${estado || "TODOS"}`, `OK - ${incidents.length} incidentes`);
    return {
      content: [{ type: "text", text: JSON.stringify({ total: incidents.length, incidents }, null, 2) }]
    };
  }
);

// TOOL 6: registrar_incidente
server.tool(
  "registrar_incidente",
  "Registra un nuevo incidente o alerta de seguridad en la base de datos SQLite del SOC CyberGuard con trazabilidad en auditoría.",
  {
    titulo: z.string().min(5).max(160).describe("Título descriptivo del incidente"),
    categoria: z
      .string()
      .min(3)
      .max(80)
      .describe("Categoría (ej: Fuerza Bruta SSH, Ataque Web OWASP, Escalación de Privilegios)"),
    severidad: z.enum(["CRITICA", "ALTA", "MEDIA", "BAJA"]),
    ip_origen: z.string().optional().describe("Dirección IPv4 relacionada (opcional)"),
    tactica_mitre: z.string().max(80).optional().describe("Técnica MITRE ATT&CK (ej: T1110 - Brute Force)"),
    descripcion: z.string().min(10).max(1500).describe("Descripción técnica del hallazgo"),
    recomendacion: z.string().min(10).max(1500).describe("Recomendación defensiva/preventiva")
  },
  async ({ titulo, categoria, severidad, ip_origen, tactica_mitre, descripcion, recomendacion }) => {
    assertDefensiveOnly(`${titulo} ${descripcion} ${recomendacion}`);
    let cleanIp = null;
    if (ip_origen && ip_origen.trim()) {
      if (!isValidIPv4(ip_origen.trim())) {
        throw new Error(`La IP origen "${ip_origen}" no tiene un formato IPv4 válido.`);
      }
      cleanIp = ip_origen.trim();
    }

    const now = new Date().toISOString();
    const nextNum = db.prepare("SELECT COUNT(*) AS c FROM incidents").get().c + 1;
    const code = `INC-2026-${String(nextNum).padStart(3, "0")}`;

    const stmt = db.prepare(`
      INSERT INTO incidents (code, created_at, updated_at, title, category, severity, source_ip, status, mitre_tactic, description, recommendation, analyst_notes)
      VALUES (?, ?, ?, ?, ?, ?, ?, 'ABIERTO', ?, ?, ?, ?)
    `);
    const info = stmt.run(
      code,
      now,
      now,
      sanitizeText(titulo, 160),
      sanitizeText(categoria, 80),
      severidad,
      cleanIp,
      sanitizeText(tactica_mitre || "Por clasificar", 80),
      sanitizeText(descripcion, 1500),
      sanitizeText(recomendacion, 1500),
      "Creado vía herramienta MCP registrar_incidente"
    );

    const created = db.prepare("SELECT * FROM incidents WHERE id = ?").get(info.lastInsertRowid);
    logAudit("MCP_TOOL", "registrar_incidente", code, `OK - Severidad ${severidad}`);

    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              message: `Incidente ${code} registrado correctamente en la base de datos SOC.`,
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

// TOOL 7: actualizar_estado_incidente
server.tool(
  "actualizar_estado_incidente",
  "Actualiza el estado operativo de un incidente existente (ABIERTO, EN_INVESTIGACION, CONTENIDO, RESUELTO, FALSO_POSITIVO) y agrega notas de seguimiento.",
  {
    codigo_o_id: z.string().describe("Código del incidente (ej: INC-2026-002) o su ID numérico"),
    nuevo_estado: z.enum(["ABIERTO", "EN_INVESTIGACION", "CONTENIDO", "RESUELTO", "FALSO_POSITIVO"]),
    notas_analista: z.string().max(1000).optional().describe("Notas defensivas de investigación o contención")
  },
  async ({ codigo_o_id, nuevo_estado, notas_analista }) => {
    const key = codigo_o_id.trim();
    const existing = /^\d+$/.test(key)
      ? db.prepare("SELECT * FROM incidents WHERE id = ?").get(Number(key))
      : db.prepare("SELECT * FROM incidents WHERE UPPER(code) = UPPER(?)").get(key);

    if (!existing) {
      throw new Error(`No se encontró ningún incidente con identificador "${codigo_o_id}".`);
    }

    const now = new Date().toISOString();
    const mergedNotes = notas_analista
      ? `${existing.analyst_notes ? existing.analyst_notes + "\n" : ""}[${now.slice(0, 16)}] ${sanitizeText(notas_analista, 800)}`
      : existing.analyst_notes;

    db.prepare("UPDATE incidents SET status = ?, updated_at = ?, analyst_notes = ? WHERE id = ?").run(
      nuevo_estado,
      now,
      mergedNotes,
      existing.id
    );

    const updated = db.prepare("SELECT * FROM incidents WHERE id = ?").get(existing.id);
    logAudit(
      "MCP_TOOL",
      "actualizar_estado_incidente",
      existing.code,
      `OK - ${existing.status} -> ${nuevo_estado}`
    );

    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              message: `Incidente ${existing.code} actualizado de ${existing.status} a ${nuevo_estado}.`,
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

// TOOL 8: generar_reporte_seguridad
server.tool(
  "generar_reporte_seguridad",
  "Genera un reporte ejecutivo de ciberseguridad en Markdown consolidando KPIs de SQLite, incidentes activos, análisis de logs y recomendaciones preventivas, guardándolo como Resource MCP en data/reports/.",
  {
    titulo: z
      .string()
      .max(120)
      .default("Reporte Ejecutivo SOC CyberGuard")
      .describe("Título del reporte de seguridad"),
    incluir_logs: z.boolean().default(true).describe("Incluir hallazgos correlacionados de los archivos de log")
  },
  async ({ titulo, incluir_logs }) => {
    const summary = getSocSummary();
    const openIncidents = db
      .prepare("SELECT * FROM incidents WHERE status IN ('ABIERTO','EN_INVESTIGACION','CONTENIDO') ORDER BY created_at DESC")
      .all();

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
      logSection = `\n## 3. Análisis de Archivos de Log\n${bullets.join("\n")}\n`;
    }

    const now = new Date();
    const stamp = now.toISOString().replace(/[:.]/g, "-").slice(0, 19);
    const filename = `reporte-soc-${stamp}.md`;
    const reportPath = resolveWithinDir(REPORTS_DIR, filename, [".md"]);

    const md = `# ${sanitizeText(titulo, 120)}

**Fecha de generación:** ${now.toLocaleString("es-CO")}  
**Postura actual del SOC:** \`${summary.posture}\`  
**Enfoque:** Monitoreo defensivo sobre entorno controlado (CyberGuard MCP)  

## 1. Indicadores Clave (KPIs)
| Métrica | Valor |
|---|---|
| Eventos de seguridad registrados | ${summary.kpis.totalEvents} |
| Alertas de severidad CRÍTICA | ${summary.kpis.criticalAlerts} |
| Total de incidentes | ${summary.kpis.totalIncidents} |
| Incidentes abiertos / en investigación | ${summary.kpis.openIncidents} |
| IPs con actividad de alto riesgo | ${summary.kpis.suspiciousIps} |

## 2. Incidentes Activos Prioritarios
${
  openIncidents.length
    ? openIncidents
        .map(
          (i) =>
            `### [${i.code}] ${i.title}\n- **Severidad:** ${i.severity} | **Estado:** ${i.status} | **IP Origen:** ${i.source_ip || "N/A"}\n- **MITRE ATT&CK:** ${i.mitre_tactic}\n- **Detalle:** ${i.description}\n- **Acción preventiva:** ${i.recommendation}`
        )
        .join("\n\n")
    : "_No existen incidentes activos pendientes._"
}
${logSection}
## 4. Top Direcciones IP Observadas
${summary.topSourceIps
  .map((ip) => `- \`${ip.source_ip}\`: ${ip.events} eventos totales (${ip.high_risk_events} de riesgo alto/crítico)`)
  .join("\n")}

## 5. Recomendaciones Preventivas Prioritarias
1. **Endurecimiento SSH:** Desactivar autenticación por contraseña y acceso directo \`root\`; aplicar Fail2Ban y llaves SSH Ed25519.
2. **Protección Aplicativa (OWASP):** Verificar consultas parametrizadas, CSP contra XSS y reglas WAF frente a escáneres automatizados.
3. **Contención Interna:** Auditar inmediatamente la cuenta \`intern01\` (intento de lectura de \`/etc/shadow\`) y aislar preventivamente el host \`10.0.1.44\` (egreso bloqueado a puerto 4444).
4. **Higiene Perimetral:** Mantener política DENY por defecto en UFW/Firewall y centralizar correlación continua con CyberGuard MCP.
`;

    writeFileSync(reportPath, md, "utf-8");
    const resourceUri = `cyberguard://reportes/${filename}`;
    logAudit("MCP_TOOL", "generar_reporte_seguridad", filename, "OK - Reporte guardado como Resource MCP");

    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              message: `Reporte generado y expuesto como MCP Resource: ${resourceUri}`,
              filename,
              resourceUri,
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

// MCP Prompts
server.prompt(
  "auditoria_soc_diaria",
  "Plantilla de auditoría defensiva completa usando las herramientas de CyberGuard",
  {},
  async () => ({
    messages: [
      {
        role: "user",
        content: {
          type: "text",
          text: "Ejecuta una auditoría defensiva completa del SOC CyberGuard: 1) corre detectar_patrones_sospechosos, 2) revisa listar_incidentes abiertos, 3) investiga la IP de mayor riesgo con consultar_ip, y 4) entrega un resumen ejecutivo priorizado con recomendaciones preventivas."
        }
      }
    ]
  })
);

server.prompt(
  "investigar_ip_sospechosa",
  "Investiga una dirección IP y correlaciona su actividad con los playbooks defensivos",
  { ip: z.string().describe("Dirección IPv4 a investigar") },
  async ({ ip }) => ({
    messages: [
      {
        role: "user",
        content: {
          type: "text",
          text: `Investiga de forma defensiva la dirección IP ${ip} usando consultar_ip y consultar_eventos. Indica su nivel de riesgo, eventos asociados, si ya existe un incidente y qué playbook defensivo aplicar.`
        }
      }
    ]
  })
);

const transport = new StdioServerTransport();
await server.connect(transport);
console.error("CyberGuard MCP Server iniciado (stdio) - 8 tools, 4 resources, 2 prompts");
