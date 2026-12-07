import { normalizeDateBound } from "./security.js";

export const DETECTION_RULES = [
  {
    id: "R-01",
    name: "fuerza_bruta",
    title: "Fuerza bruta por intentos fallidos repetidos",
    description:
      "Más de 5 intentos fallidos desde la misma dirección IP dentro de una ventana de 5 minutos.",
    threshold: 6,
    windowMinutes: 5,
    severity: "ALTA",
    mitre: "T1110 - Brute Force",
    playbook: "fuerza-bruta",
    recommendation:
      "Bloquear temporalmente la IP origen en firewall/Fail2Ban, deshabilitar acceso SSH con contraseña y exigir llaves SSH o doble factor (MFA)."
  },
  {
    id: "R-02",
    name: "multiples_usuarios",
    title: "Una IP probando múltiples cuentas de usuario",
    description:
      "Una misma dirección IP genera intentos fallidos contra 5 o más usuarios distintos en 15 minutos (Password Spraying).",
    threshold: 5,
    windowMinutes: 15,
    severity: "ALTA",
    mitre: "T1110.003 - Password Spraying",
    playbook: "fuerza-bruta",
    recommendation:
      "Aplicar bloqueo por IP en autenticación, habilitar protección contra password spraying y exigir política de contraseñas robustas más MFA."
  },
  {
    id: "R-03",
    name: "fuera_de_horario",
    title: "Acceso o intento privilegiado fuera del horario laboral",
    description:
      "Inicio de sesión exitoso o intento de escalación de privilegios fuera del horario laboral (antes de las 07:00 o desde las 20:00).",
    threshold: 1,
    windowMinutes: 60,
    severity: "MEDIA",
    mitre: "T1078 - Valid Accounts",
    playbook: "fuera-de-horario",
    recommendation:
      "Verificar con el usuario si la conexión nocturna fue autorizada, revisar permisos sudo bajo mínimo privilegio y restringir accesos fuera de horario."
  },
  {
    id: "R-04",
    name: "rutas_sensibles",
    title: "Peticiones repetidas a rutas o parámetros sensibles",
    description:
      "Cuatro o más peticiones en 10 minutos desde la misma IP hacia rutas administrativas o payloads sensibles (/admin, /.env, /.git, /wp-admin, SQLi, Path Traversal).",
    threshold: 4,
    windowMinutes: 10,
    severity: "ALTA",
    mitre: "T1595.003 - Wordlist Scanning / T1190",
    playbook: "rutas-sensibles",
    recommendation:
      "Confirmar rechazo HTTP (403/404), activar reglas WAF con rate-limiting, restringir rutas administrativas a VPN y verificar consultas SQL parametrizadas."
  }
];

export const RECOMMENDATIONS_BY_TYPE = {
  fuerza_bruta: DETECTION_RULES[0].recommendation,
  multiples_usuarios: DETECTION_RULES[1].recommendation,
  fuera_de_horario: DETECTION_RULES[2].recommendation,
  rutas_sensibles: DETECTION_RULES[3].recommendation,
  "Fuerza Bruta SSH": DETECTION_RULES[0].recommendation,
  "Password Spraying": DETECTION_RULES[1].recommendation,
  "Acceso Fuera de Horario": DETECTION_RULES[2].recommendation,
  "Escalación de Privilegios":
    "Suspender la sesión del usuario implicado, auditar el historial de comandos sudo y restringir /etc/sudoers al mínimo privilegio.",
  "Ataque Web OWASP": DETECTION_RULES[3].recommendation,
  "Rutas Sensibles": DETECTION_RULES[3].recommendation,
  "Reconocimiento / Escaneo":
    "Mantener política DENY por defecto en el firewall perimetral y aplicar bloqueo temporal automático ante escaneos de puertos."
};

const SENSITIVE_PATTERN =
  /(\/admin\b|\/\.env\b|\/\.git|\/wp-admin|\/phpmyadmin|\/backup|\/etc\/passwd|\/etc\/shadow|UNION\s+SELECT|OR\s+1=1|<script|SQL_INJECTION|PATH_TRAVERSAL|WEB_SCANNER|XSS_ATTEMPT)/i;

function parseEventMs(ts) {
  const ms = Date.parse(ts);
  return Number.isNaN(ms) ? 0 : ms;
}

function getLocalHour(ts) {
  const match = String(ts).match(/T(\d{2}):/);
  if (match) return Number(match[1]);
  return new Date(ts).getHours();
}

function buildAlertCandidate(rule, sourceIp, matchedEvents, summary, severityOverride = null) {
  const ids = matchedEvents.map((e) => e.id);
  const sorted = [...matchedEvents].sort((a, b) => parseEventMs(a.timestamp) - parseEventMs(b.timestamp));
  const first = sorted[0];
  const last = sorted[sorted.length - 1];
  return {
    rule_id: rule.id,
    rule_name: rule.name,
    severity: severityOverride || rule.severity,
    source_ip: sourceIp,
    summary,
    event_ids: JSON.stringify(ids),
    event_count: ids.length,
    window_start: first.timestamp,
    window_end: last.timestamp,
    fingerprint: `${rule.id}:${sourceIp}:${first.timestamp}`
  };
}

/**
 * Evalúa las reglas de detección deterministas sobre SQLite y persiste alertas nuevas sin duplicarlas.
 */
export function runDetectionRules(db, { desde, hasta } = {}) {
  const where = ["1=1"];
  const params = [];

  if (desde) {
    where.push("timestamp >= ?");
    params.push(normalizeDateBound(desde, false));
  }
  if (hasta) {
    where.push("timestamp <= ?");
    params.push(normalizeDateBound(hasta, true));
  }

  const events = db
    .prepare(`SELECT * FROM security_events WHERE ${where.join(" AND ")} ORDER BY timestamp ASC, id ASC`)
    .all(...params);

  const candidates = [];
  const byIp = new Map();
  for (const ev of events) {
    if (!byIp.has(ev.source_ip)) byIp.set(ev.source_ip, []);
    byIp.get(ev.source_ip).push(ev);
  }

  // Regla R-01: >5 intentos fallidos desde la misma IP en 5 minutos
  const rule1 = DETECTION_RULES[0];
  const win1Ms = rule1.windowMinutes * 60 * 1000;
  for (const [ip, list] of byIp.entries()) {
    const failed = list.filter((e) => e.result === "fallido");
    let i = 0;
    while (i < failed.length) {
      const startMs = parseEventMs(failed[i].timestamp);
      let j = i;
      while (j + 1 < failed.length && parseEventMs(failed[j + 1].timestamp) - startMs <= win1Ms) {
        j++;
      }
      const cluster = failed.slice(i, j + 1);
      if (cluster.length >= rule1.threshold) {
        const users = [...new Set(cluster.map((e) => e.username).filter(Boolean))];
        candidates.push(
          buildAlertCandidate(
            rule1,
            ip,
            cluster,
            `Fuerza bruta detectada: ${cluster.length} intentos fallidos desde ${ip} en <= ${rule1.windowMinutes} min (${users.length} usuario(s)).`
          )
        );
        i = j + 1;
      } else {
        i++;
      }
    }
  }

  // Regla R-02: una misma IP probando >=5 usuarios distintos fallidos en 15 minutos
  const rule2 = DETECTION_RULES[1];
  const win2Ms = rule2.windowMinutes * 60 * 1000;
  for (const [ip, list] of byIp.entries()) {
    const failedWithUser = list.filter((e) => e.result === "fallido" && e.username);
    let i = 0;
    while (i < failedWithUser.length) {
      const startMs = parseEventMs(failedWithUser[i].timestamp);
      let j = i;
      while (j + 1 < failedWithUser.length && parseEventMs(failedWithUser[j + 1].timestamp) - startMs <= win2Ms) {
        j++;
      }
      const cluster = failedWithUser.slice(i, j + 1);
      const distinctUsers = new Set(cluster.map((e) => e.username));
      if (distinctUsers.size >= rule2.threshold) {
        candidates.push(
          buildAlertCandidate(
            rule2,
            ip,
            cluster,
            `Múltiples usuarios probados desde ${ip}: ${distinctUsers.size} cuentas distintas en ${rule2.windowMinutes} min.`
          )
        );
        i = j + 1;
      } else {
        i++;
      }
    }
  }

  // Regla R-03: accesos exitosos o eventos de escalación fuera del horario laboral (07:00 - 19:59)
  const rule3 = DETECTION_RULES[2];
  const offHoursBuckets = new Map();
  for (const ev of events) {
    const hour = getLocalHour(ev.timestamp);
    const isOffHours = hour < 7 || hour >= 20;
    const isRelevant = ev.result === "exitoso" || ev.event_type === "PRIVILEGE_ESCALATION";
    if (!isOffHours || !isRelevant) continue;
    const hourBucket = String(ev.timestamp).slice(0, 13);
    const key = `${ev.source_ip}:${hourBucket}`;
    if (!offHoursBuckets.has(key)) offHoursBuckets.set(key, []);
    offHoursBuckets.get(key).push(ev);
  }
  for (const [key, cluster] of offHoursBuckets.entries()) {
    const ip = key.split(":")[0];
    const hasEsc = cluster.some((e) => e.event_type === "PRIVILEGE_ESCALATION" || e.severity === "CRITICA");
    candidates.push(
      buildAlertCandidate(
        rule3,
        ip,
        cluster,
        `Actividad fuera de horario laboral desde ${ip}: ${cluster.length} evento(s) entre las ${String(cluster[0].timestamp).slice(11, 16)}.`,
        hasEsc ? "ALTA" : rule3.severity
      )
    );
  }

  // Regla R-04: >=4 peticiones repetidas a rutas o parámetros sensibles en 10 minutos
  const rule4 = DETECTION_RULES[3];
  const win4Ms = rule4.windowMinutes * 60 * 1000;
  for (const [ip, list] of byIp.entries()) {
    const sensitive = list.filter((e) => SENSITIVE_PATTERN.test(`${e.event_type} ${e.details}`));
    let i = 0;
    while (i < sensitive.length) {
      const startMs = parseEventMs(sensitive[i].timestamp);
      let j = i;
      while (j + 1 < sensitive.length && parseEventMs(sensitive[j + 1].timestamp) - startMs <= win4Ms) {
        j++;
      }
      const cluster = sensitive.slice(i, j + 1);
      if (cluster.length >= rule4.threshold) {
        candidates.push(
          buildAlertCandidate(
            rule4,
            ip,
            cluster,
            `Peticiones repetidas a rutas sensibles desde ${ip}: ${cluster.length} sondas en ${rule4.windowMinutes} min.`
          )
        );
        i = j + 1;
      } else {
        i++;
      }
    }
  }

  const maxRow = db.prepare("SELECT COALESCE(MAX(id), 0) AS maxId FROM alerts").get();
  let seq = maxRow.maxId;

  const insertStmt = db.prepare(`
    INSERT OR IGNORE INTO alerts
      (code, rule_id, rule_name, severity, source_ip, summary, event_ids, event_count, window_start, window_end, status, fingerprint, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ABIERTA', ?, ?)
  `);
  const updateEvStmt = db.prepare("UPDATE security_events SET status = 'CORRELACIONADO' WHERE id = ? AND status = 'NUEVO'");

  const newAlerts = [];
  let existingAlertsCount = 0;
  const nowIso = new Date().toISOString();

  for (const c of candidates) {
    const exists = db.prepare("SELECT id FROM alerts WHERE fingerprint = ?").get(c.fingerprint);
    if (exists) {
      existingAlertsCount++;
      continue;
    }
    seq++;
    const code = `ALT-2026-${String(seq).padStart(3, "0")}`;
    const info = insertStmt.run(
      code,
      c.rule_id,
      c.rule_name,
      c.severity,
      c.source_ip,
      c.summary,
      c.event_ids,
      c.event_count,
      c.window_start,
      c.window_end,
      c.fingerprint,
      nowIso
    );
    if (info.changes > 0) {
      const created = db.prepare("SELECT * FROM alerts WHERE id = ?").get(info.lastInsertRowid);
      newAlerts.push(created);
      for (const evId of JSON.parse(c.event_ids)) {
        updateEvStmt.run(evId);
      }
    }
  }

  const allAlerts = db.prepare("SELECT * FROM alerts ORDER BY window_end DESC, id DESC").all();

  return {
    executedAt: nowIso,
    range: { desde: desde || null, hasta: hasta || null },
    rulesEvaluated: DETECTION_RULES.length,
    eventsAnalyzed: events.length,
    newAlertsCount: newAlerts.length,
    existingAlertsCount,
    newAlerts: newAlerts.map(hydrateAlert),
    alerts: allAlerts.map(hydrateAlert)
  };
}

export function hydrateAlert(row) {
  let parsedIds = [];
  try {
    parsedIds = JSON.parse(row.event_ids || "[]");
  } catch {
    parsedIds = [];
  }
  return {
    ...row,
    event_ids: parsedIds
  };
}

export function getRecommendationsForTypes(types = []) {
  const unique = [...new Set(types.filter(Boolean))];
  const items = [];
  for (const t of unique) {
    const rec =
      RECOMMENDATIONS_BY_TYPE[t] ||
      `Aplicar contención preventiva, revisar eventos asociados a '${t}' y ejecutar el playbook correspondiente.`;
    items.push({ type: t, recommendation: rec });
  }
  if (items.length === 0) {
    items.push({
      type: "general",
      recommendation:
        "Mantener monitoreo continuo con reglas automatizadas cada 15 minutos y principio de mínimo privilegio."
    });
  }
  return items;
}

export function formatRulesMarkdown() {
  const rows = DETECTION_RULES.map(
    (r) =>
      `### ${r.id} · \`${r.name}\` (${r.severity})\n- **Regla:** ${r.description}\n- **Umbral:** ${r.threshold} evento(s) en ${r.windowMinutes} minutos\n- **MITRE ATT&CK:** ${r.mitre}\n- **Playbook:** \`cyber://playbooks/${r.playbook}\`\n- **Recomendación base:** ${r.recommendation}`
  ).join("\n\n");

  return `# Reglas de Detección CyberGuard (\`cyber://reglas\`)\n\nLas detecciones se ejecutan exclusivamente en código determinista del servidor MCP; el modelo de IA explica los hallazgos pero nunca decide arbitrariamente qué es un ataque.\n\n${rows}\n`;
}
