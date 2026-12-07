import { DatabaseSync } from "node:sqlite";
import { existsSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_DB_PATH = join(__dirname, "cyberguard.db");
export const REPORTS_DIR = join(__dirname, "reports");

export function initDatabase(dbPath = DEFAULT_DB_PATH) {
  const dir = dirname(dbPath);
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
  if (!existsSync(REPORTS_DIR)) mkdirSync(REPORTS_DIR, { recursive: true });

  const db = new DatabaseSync(dbPath);

  db.exec(`
    CREATE TABLE IF NOT EXISTS security_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp TEXT NOT NULL,
      source_ip TEXT NOT NULL,
      target_host TEXT NOT NULL,
      event_type TEXT NOT NULL,
      severity TEXT NOT NULL CHECK(severity IN ('CRITICA','ALTA','MEDIA','BAJA')),
      username TEXT,
      details TEXT NOT NULL,
      log_source TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'NUEVO' CHECK(status IN ('NUEVO','ANALIZADO','CORRELACIONADO','DESCARTADO'))
    );

    CREATE TABLE IF NOT EXISTS incidents (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      code TEXT UNIQUE NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      severity TEXT NOT NULL CHECK(severity IN ('CRITICA','ALTA','MEDIA','BAJA')),
      source_ip TEXT,
      status TEXT NOT NULL DEFAULT 'ABIERTO' CHECK(status IN ('ABIERTO','EN_INVESTIGACION','CONTENIDO','RESUELTO','FALSO_POSITIVO')),
      mitre_tactic TEXT,
      description TEXT NOT NULL,
      recommendation TEXT NOT NULL,
      analyst_notes TEXT DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS ip_reputation (
      ip TEXT PRIMARY KEY,
      classification TEXT NOT NULL,
      risk_score INTEGER NOT NULL,
      country TEXT NOT NULL,
      isp TEXT NOT NULL,
      notes TEXT NOT NULL,
      last_seen TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp TEXT NOT NULL,
      actor TEXT NOT NULL,
      action TEXT NOT NULL,
      target TEXT NOT NULL,
      result TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_events_ip ON security_events(source_ip);
    CREATE INDEX IF NOT EXISTS idx_events_sev ON security_events(severity);
    CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
  `);

  const count = db.prepare("SELECT COUNT(*) AS c FROM security_events").get().c;
  if (count === 0) {
    seedInitialData(db);
  }

  return db;
}

function seedInitialData(db) {
  const insertEvent = db.prepare(`
    INSERT INTO security_events (timestamp, source_ip, target_host, event_type, severity, username, details, log_source, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const events = [
    ["2026-12-01T03:14:01-05:00", "203.0.113.45", "srv-prod-01", "AUTH_FAILED", "ALTA", "admin", "Intento fallido SSH para usuario inexistente admin (puerto 44120)", "auth.log", "CORRELACIONADO"],
    ["2026-12-01T03:14:04-05:00", "203.0.113.45", "srv-prod-01", "AUTH_FAILED", "ALTA", "root", "Intento fallido SSH para root (puerto 44125)", "auth.log", "CORRELACIONADO"],
    ["2026-12-01T03:14:07-05:00", "203.0.113.45", "srv-prod-01", "AUTH_FAILED", "ALTA", "root", "Intento fallido SSH repetido para root (puerto 44130)", "auth.log", "CORRELACIONADO"],
    ["2026-12-01T03:14:13-05:00", "203.0.113.45", "srv-prod-01", "AUTH_FAILED", "CRITICA", "root", "Ráfaga de fuerza bruta SSH detectada (>10 intentos en 30s)", "auth.log", "CORRELACIONADO"],
    ["2026-12-01T03:14:25-05:00", "203.0.113.45", "srv-prod-01", "AUTH_FAILED", "CRITICA", "oracle", "Intento de diccionario SSH sobre cuenta de servicio oracle", "auth.log", "CORRELACIONADO"],
    ["2026-12-01T04:02:11-05:00", "198.51.100.23", "srv-prod-01", "PASSWORD_SPRAY", "ALTA", "jgarcia", "Intento fallido SSH sobre cuenta corporativa jgarcia", "auth.log", "ANALIZADO"],
    ["2026-12-01T04:02:14-05:00", "198.51.100.23", "srv-prod-01", "PASSWORD_SPRAY", "ALTA", "mlopez", "Intento fallido SSH sobre cuenta corporativa mlopez", "auth.log", "ANALIZADO"],
    ["2026-12-01T04:02:20-05:00", "198.51.100.23", "srv-prod-01", "PASSWORD_SPRAY", "ALTA", "amartinez", "Patrón de Password Spraying: 6 usuarios distintos en 15s", "auth.log", "ANALIZADO"],
    ["2026-12-01T04:45:12-05:00", "10.0.1.15", "srv-prod-01", "PRIVILEGE_ESCALATION", "CRITICA", "intern01", "Usuario intern01 intentó ejecutar 'sudo /bin/cat /etc/shadow' sin autorización", "auth.log", "NUEVO"],
    ["2026-12-01T05:12:01-05:00", "198.51.100.77", "fw-edge-01", "PORT_SCAN", "MEDIA", null, "Escaneo TCP SYN bloqueado por UFW en 10 puertos sensibles (22,23,445,3306,3389,5432,6379)", "firewall.log", "ANALIZADO"],
    ["2026-12-01T09:10:02-05:00", "192.0.2.88", "web-portal-01", "SQL_INJECTION", "CRITICA", null, "Payload SQLi bloqueado (403): /login?user=admin' OR 1=1-- (UA: sqlmap/1.8.2)", "web-access.log", "CORRELACIONADO"],
    ["2026-12-01T09:10:05-05:00", "192.0.2.88", "web-portal-01", "SQL_INJECTION", "CRITICA", null, "Payload UNION SELECT bloqueado (403) en /api/usuarios", "web-access.log", "CORRELACIONADO"],
    ["2026-12-01T09:10:09-05:00", "192.0.2.88", "web-portal-01", "PATH_TRAVERSAL", "ALTA", null, "Intento de lectura de ../../../../etc/passwd rechazado (400)", "web-access.log", "ANALIZADO"],
    ["2026-12-01T09:10:18-05:00", "192.0.2.88", "web-portal-01", "XSS_ATTEMPT", "MEDIA", null, "Payload <script>alert(document.cookie)</script> bloqueado en /search", "web-access.log", "ANALIZADO"],
    ["2026-12-01T09:10:22-05:00", "192.0.2.88", "web-portal-01", "WEB_SCANNER", "MEDIA", null, "Escaneo automatizado Nikto/2.5.0 sobre /.env, /.git/config, /backup.sql (6 respuestas 404)", "web-access.log", "ANALIZADO"],
    ["2026-12-01T09:15:44-05:00", "185.220.101.45", "srv-prod-01", "AUTH_FAILED", "ALTA", "root", "6 intentos fallidos SSH desde nodo de salida anónimo conocido", "auth.log", "NUEVO"],
    ["2026-12-01T10:20:01-05:00", "203.0.113.99", "web-portal-01", "API_BRUTE_FORCE", "ALTA", "api-login", "6 respuestas HTTP 401 consecutivas en /api/auth/login vía Python-requests", "web-access.log", "NUEVO"],
    ["2026-12-01T11:02:45-05:00", "10.0.1.44", "fw-edge-01", "SUSPICIOUS_EGRESS", "CRITICA", null, "Intento saliente bloqueado hacia 185.220.101.45 puerto 4444 (posible C2 simulado)", "firewall.log", "NUEVO"],
    ["2026-12-01T08:30:15-05:00", "10.0.1.25", "srv-prod-01", "AUTH_SUCCESS", "BAJA", "secops", "Inicio de sesión SSH válido con llave pública corporativa", "auth.log", "DESCARTADO"],
    ["2026-12-01T10:05:22-05:00", "10.0.1.12", "srv-prod-01", "AUTH_SUCCESS", "BAJA", "deploy", "Despliegue autorizado mediante llave pública CI/CD", "auth.log", "DESCARTADO"]
  ];

  for (const ev of events) insertEvent.run(...ev);

  const insertIncident = db.prepare(`
    INSERT INTO incidents (code, created_at, updated_at, title, category, severity, source_ip, status, mitre_tactic, description, recommendation, analyst_notes)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const incidents = [
    [
      "INC-2026-001",
      "2026-12-01T03:16:00-05:00",
      "2026-12-01T08:40:00-05:00",
      "Ataque de Fuerza Bruta SSH contra srv-prod-01",
      "Fuerza Bruta SSH",
      "CRITICA",
      "203.0.113.45",
      "CONTENIDO",
      "T1110 - Brute Force",
      "Se registraron 12 intentos fallidos de autenticación SSH en 33 segundos contra cuentas root, admin, postgres y oracle desde la IP simulada 203.0.113.45.",
      "Aplicar bloqueo temporal en Fail2Ban, deshabilitar PermitRootLogin y PasswordAuthentication en sshd_config, y exigir llaves SSH Ed25519.",
      "Bloqueo preventivo simulado verificado en firewall.log (UFW BLOCK a las 10:14)."
    ],
    [
      "INC-2026-002",
      "2026-12-01T04:47:00-05:00",
      "2026-12-01T04:47:00-05:00",
      "Intento no autorizado de escalación de privilegios (sudo /etc/shadow)",
      "Escalación de Privilegios",
      "CRITICA",
      "10.0.1.15",
      "ABIERTO",
      "T1548.003 - Sudo and Sudo Caching",
      "La cuenta interna intern01 intentó leer /etc/shadow y abrir /bin/bash como root fuera de horario laboral (04:45 AM), generando rechazo en sudoers.",
      "Suspender preventivamente la sesión de intern01, auditar historial de comandos y revisar permisos asignados bajo principio de mínimo privilegio.",
      "Pendiente validación con líder de infraestructura."
    ],
    [
      "INC-2026-003",
      "2026-12-01T09:12:00-05:00",
      "2026-12-01T09:30:00-05:00",
      "Sondeo OWASP (SQLi, Path Traversal, XSS y Nikto) en web-portal-01",
      "Ataque Web OWASP",
      "ALTA",
      "192.0.2.88",
      "EN_INVESTIGACION",
      "T1190 - Exploit Public-Facing Application",
      "Se detectaron múltiples payloads de inyección SQL (sqlmap), path traversal (../etc/passwd), XSS y reconocimiento de archivos sensibles (.env, .git) desde 192.0.2.88.",
      "Confirmar que todas las peticiones fueron rechazadas (400/403/404), endurecer reglas WAF, verificar consultas parametrizadas y aplicar rate-limiting.",
      "Ninguna petición maliciosa retornó HTTP 200. Monitoreo activo."
    ],
    [
      "INC-2026-004",
      "2026-12-01T11:04:00-05:00",
      "2026-12-01T11:04:00-05:00",
      "Tráfico saliente sospechoso bloqueado hacia puerto 4444",
      "Conexión Saliente Anómala",
      "CRITICA",
      "10.0.1.44",
      "ABIERTO",
      "T1071 - Application Layer Protocol (C2)",
      "El firewall perimetral bloqueó dos intentos de conexión saliente desde el host interno 10.0.1.44 hacia 185.220.101.45:4444.",
      "Aislar preventivamente la estación 10.0.1.44 en VLAN de cuarentena, ejecutar análisis antimalware defensivo e inspeccionar procesos activos.",
      "Requiere atención inmediata del analista SOC."
    ],
    [
      "INC-2026-005",
      "2026-12-01T05:15:00-05:00",
      "2026-12-01T09:00:00-05:00",
      "Escaneo de puertos TCP SYN en perímetro",
      "Reconocimiento / Escaneo",
      "MEDIA",
      "198.51.100.77",
      "RESUELTO",
      "T1046 - Network Service Discovery",
      "Escaneo secuencial bloqueado por UFW sobre 10 puertos administrativos y de bases de datos.",
      "Mantener política DENY por defecto en puertos no públicos y revisar alertas de correlación semanalmente.",
      "Tráfico bloqueado 100% en perímetro sin impacto en servicios."
    ]
  ];

  for (const inc of incidents) insertIncident.run(...inc);

  const insertIp = db.prepare(`
    INSERT INTO ip_reputation (ip, classification, risk_score, country, isp, notes, last_seen)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);

  const ips = [
    ["203.0.113.45", "SIMULADA_MALICIOSA (TEST-NET-3)", 92, "Entorno Laboratorio RFC 5737", "RFC5737-TEST-NET-3", "Origen de fuerza bruta SSH simulada (12 intentos en auth.log).", "2026-12-01T10:14:25-05:00"],
    ["192.0.2.88", "SIMULADA_ESCANER_WEB (TEST-NET-1)", 88, "Entorno Laboratorio RFC 5737", "RFC5737-TEST-NET-1", "Origen de pruebas SQLi/XSS/Nikto en web-access.log.", "2026-12-01T09:10:27-05:00"],
    ["198.51.100.23", "SIMULADA_PASSWORD_SPRAY (TEST-NET-2)", 79, "Entorno Laboratorio RFC 5737", "RFC5737-TEST-NET-2", "Intentos distribuidos de Password Spraying contra 6 usuarios.", "2026-12-01T04:02:26-05:00"],
    ["198.51.100.77", "SIMULADA_RECONOCIMIENTO (TEST-NET-2)", 65, "Entorno Laboratorio RFC 5737", "RFC5737-TEST-NET-2", "Escaneo TCP SYN sobre 10 puertos bloqueado en firewall.log.", "2026-12-01T05:12:04-05:00"],
    ["203.0.113.99", "SIMULADA_API_BRUTEFORCE (TEST-NET-3)", 74, "Entorno Laboratorio RFC 5737", "RFC5737-TEST-NET-3", "Ráfaga de HTTP 401 contra /api/auth/login.", "2026-12-01T10:20:06-05:00"],
    ["185.220.101.45", "NODO_ANONIMIZACION_ALTO_RIESGO", 85, "Alemania (Referencia OSINT)", "Tor Exit Node (Referencia)", "IP asociada en datasets públicos de inteligencia defensiva a tráfico anónimo y sondeos SSH.", "2026-12-01T11:03:10-05:00"],
    ["10.0.1.15", "RED_INTERNA_CORPORATIVA", 70, "Red Privada RFC 1918", "LAN Interna UNIAJC-Lab", "Estación interna asociada al intento no autorizado de sudo por intern01.", "2026-12-01T04:45:39-05:00"],
    ["10.0.1.44", "RED_INTERNA_REVISION_URGENTE", 90, "Red Privada RFC 1918", "LAN Interna UNIAJC-Lab", "Host interno con tráfico saliente bloqueado hacia puerto 4444.", "2026-12-01T11:03:10-05:00"]
  ];

  for (const row of ips) insertIp.run(...row);

  const insertAudit = db.prepare(`
    INSERT INTO audit_log (timestamp, actor, action, target, result)
    VALUES (?, ?, ?, ?, ?)
  `);
  insertAudit.run(new Date().toISOString(), "SYSTEM_SEED", "INIT_DATABASE", "cyberguard.db", "OK - Base de datos defensiva inicializada con eventos, incidentes e inteligencia IP simulada");
}

// Run directly when executed via `npm run seed`
const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const db = initDatabase();
  const ev = db.prepare("SELECT COUNT(*) AS c FROM security_events").get().c;
  const inc = db.prepare("SELECT COUNT(*) AS c FROM incidents").get().c;
  const ips = db.prepare("SELECT COUNT(*) AS c FROM ip_reputation").get().c;
  console.log(`Base de datos inicializada en ${DEFAULT_DB_PATH}`);
  console.log(`- Eventos: ${ev}`);
  console.log(`- Incidentes: ${inc}`);
  console.log(`- Registros IP: ${ips}`);
  db.close();
}
