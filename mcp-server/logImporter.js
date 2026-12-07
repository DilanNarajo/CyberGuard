import { readFileSync } from "node:fs";
import { isValidIPv4, sanitizeText } from "./security.js";

function parseCsvRow(line) {
  const cols = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === "," && !inQuotes) {
      cols.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  cols.push(cur.trim());
  return cols;
}

function toIsoTimestampFromSyslog(monthStr, dayStr, timeStr) {
  const months = {
    Jan: "01", Feb: "02", Mar: "03", Apr: "04", May: "05", Jun: "06",
    Jul: "07", Aug: "08", Sep: "09", Oct: "10", Nov: "11", Dec: "12"
  };
  const m = months[monthStr] || "12";
  const d = String(dayStr).padStart(2, "0");
  return `2026-${m}-${d}T${timeStr}-05:00`;
}

function toIsoTimestampFromWeb(webDateStr) {
  // 07/Dec/2026:04:10:02 -0500
  const m = webDateStr.match(/^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}:\d{2}:\d{2})\s+([+-]\d{4})$/);
  if (!m) return "2026-12-07T00:00:00-05:00";
  const months = {
    Jan: "01", Feb: "02", Mar: "03", Apr: "04", May: "05", Jun: "06",
    Jul: "07", Aug: "08", Sep: "09", Oct: "10", Nov: "11", Dec: "12"
  };
  const tz = `${m[5].slice(0, 3)}:${m[5].slice(3)}`;
  return `${m[3]}-${months[m[2]] || "12"}-${m[1]}T${m[4]}${tz}`;
}

function normalizeCsvTimestamp(raw) {
  const clean = String(raw || "").trim();
  if (/^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}$/.test(clean)) {
    return `${clean.replace(" ", "T")}-05:00`;
  }
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/.test(clean)) {
    return `${clean}-05:00`;
  }
  return clean;
}

function inferTypeFromContent(filename, raw) {
  if (filename.toLowerCase().endsWith(".csv") || raw.trimStart().startsWith("fecha_hora,")) return "csv";
  if (/\[UFW\s+(BLOCK|ALLOW)\]/i.test(raw)) return "firewall";
  if (/"(GET|POST|PUT|DELETE|HEAD)\s+[^"]+"\s+\d{3}/.test(raw)) return "web";
  return "auth";
}

/**
 * Parsea un archivo .csv o .log y normaliza sus líneas en eventos compatibles con security_events.
 */
export function parseLogFileForImport(filePath, filename, tipo = "auto") {
  const raw = readFileSync(filePath, "utf-8");
  const lines = raw.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const detectedType = tipo && tipo !== "auto" ? tipo : inferTypeFromContent(filename, raw);

  const normalized = [];
  let skipped = 0;

  if (detectedType === "csv") {
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (i === 0 && line.toLowerCase().startsWith("fecha_hora,")) continue;
      const [fechaHora, origenIp, usuario, servicio, resultado, ...rest] = parseCsvRow(line);
      const detalle = rest.join(", ");
      if (!fechaHora || !isValidIPv4(origenIp)) {
        skipped++;
        continue;
      }
      const resNorm = String(resultado || "").toLowerCase() === "exitoso" ? "exitoso" : "fallido";
      const svcNorm = sanitizeText(servicio || "web", 40).toLowerCase();
      const detNorm = sanitizeText(detalle || "Evento importado CSV", 400);
      let eventType = resNorm === "exitoso" ? "AUTH_SUCCESS" : "AUTH_FAILED";
      let severity = resNorm === "exitoso" ? "BAJA" : "ALTA";

      if (/\/admin|\/\.env|\/\.git|\/wp-admin|UNION SELECT|OR 1=1/i.test(detNorm)) {
        eventType = "SENSITIVE_PATH_PROBE";
        severity = "ALTA";
      } else if (svcNorm === "web" && resNorm === "exitoso") {
        eventType = "WEB_ACCESS";
        severity = "BAJA";
      }

      normalized.push({
        timestamp: normalizeCsvTimestamp(fechaHora),
        source_ip: origenIp.trim(),
        target_host: svcNorm === "ssh" ? "srv-prod-01" : "web-portal-01",
        event_type: eventType,
        severity,
        username: usuario ? sanitizeText(usuario, 180) : null,
        service: svcNorm,
        result: resNorm,
        details: detNorm,
        log_source: filename
      });
    }
  } else if (detectedType === "auth") {
    for (const line of lines) {
      const fail = line.match(
        /^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+sshd\[\d+\]:\s+Failed password for (?:invalid user |user )?(\S+)\s+from\s+(\d{1,3}(?:\.\d{1,3}){3})/i
      );
      if (fail) {
        const [, mon, day, time, host, user, ip] = fail;
        if (!isValidIPv4(ip)) {
          skipped++;
          continue;
        }
        normalized.push({
          timestamp: toIsoTimestampFromSyslog(mon, day, time),
          source_ip: ip,
          target_host: host,
          event_type: "AUTH_FAILED",
          severity: "ALTA",
          username: sanitizeText(user, 180),
          service: "ssh",
          result: "fallido",
          details: sanitizeText(line, 400),
          log_source: filename
        });
        continue;
      }

      const ok = line.match(
        /^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+sshd\[\d+\]:\s+Accepted\s+\S+\s+for\s+(\S+)\s+from\s+(\d{1,3}(?:\.\d{1,3}){3})/i
      );
      if (ok) {
        const [, mon, day, time, host, user, ip] = ok;
        normalized.push({
          timestamp: toIsoTimestampFromSyslog(mon, day, time),
          source_ip: ip,
          target_host: host,
          event_type: "AUTH_SUCCESS",
          severity: "BAJA",
          username: sanitizeText(user, 180),
          service: "ssh",
          result: "exitoso",
          details: sanitizeText(line, 400),
          log_source: filename
        });
        continue;
      }

      const sudo = line.match(
        /^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+sudo\[\d+\]:\s+(\S+)\s+:/i
      );
      if (sudo) {
        const [, mon, day, time, host, user] = sudo;
        normalized.push({
          timestamp: toIsoTimestampFromSyslog(mon, day, time),
          source_ip: "198.51.100.55",
          target_host: host,
          event_type: "PRIVILEGE_ESCALATION",
          severity: "CRITICA",
          username: sanitizeText(user, 180),
          service: "sudo",
          result: "fallido",
          details: sanitizeText(line, 400),
          log_source: filename
        });
        continue;
      }
      skipped++;
    }
  } else if (detectedType === "web") {
    for (const line of lines) {
      const m = line.match(
        /^(\d{1,3}(?:\.\d{1,3}){3})\s+-\s+-\s+\[([^\]]+)\]\s+"(\S+)\s+([^"]+)\s+HTTP\/[\d.]+"\s+(\d{3})\s+\d+\s+"[^"]*"\s+"([^"]*)"/
      );
      if (!m) {
        skipped++;
        continue;
      }
      const [, ip, tsRaw, method, url, statusStr, ua] = m;
      const status = Number(statusStr);
      const isOk = status >= 200 && status < 400;
      let eventType = isOk ? "WEB_ACCESS" : "HTTP_DENIED";
      let severity = isOk ? "BAJA" : "MEDIA";

      if (/('|\bOR\b\s+1=1|UNION\s+SELECT|sqlmap)/i.test(`${url} ${ua}`)) {
        eventType = "SQL_INJECTION";
        severity = "CRITICA";
      } else if (/(\.\.\/|\/etc\/passwd|\/etc\/shadow)/i.test(url)) {
        eventType = "PATH_TRAVERSAL";
        severity = "ALTA";
      } else if (/(<script|document\.cookie)/i.test(url)) {
        eventType = "XSS_ATTEMPT";
        severity = "MEDIA";
      } else if (/(\/\.env|\/\.git|\/wp-admin|\/phpmyadmin|\/backup|\/admin)/i.test(url)) {
        eventType = "SENSITIVE_PATH_PROBE";
        severity = "ALTA";
      }

      normalized.push({
        timestamp: toIsoTimestampFromWeb(tsRaw),
        source_ip: ip,
        target_host: "web-portal-01",
        event_type: eventType,
        severity,
        username: null,
        service: "web",
        result: isOk ? "exitoso" : "fallido",
        details: sanitizeText(`${method} ${url} HTTP ${status} (${ua})`, 400),
        log_source: filename
      });
    }
  } else if (detectedType === "firewall") {
    for (const line of lines) {
      const m = line.match(
        /^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+kernel:\s+\[UFW\s+(BLOCK|ALLOW)\].*SRC=(\d{1,3}(?:\.\d{1,3}){3})\s+DST=(\d{1,3}(?:\.\d{1,3}){3}).*DPT=(\d+)/i
      );
      if (!m) {
        skipped++;
        continue;
      }
      const [, mon, day, time, host, action, srcIp, dstIp, dpt] = m;
      const isBlock = action.toUpperCase() === "BLOCK";
      normalized.push({
        timestamp: toIsoTimestampFromSyslog(mon, day, time),
        source_ip: srcIp,
        target_host: host,
        event_type: isBlock ? "FIREWALL_BLOCK" : "FIREWALL_ALLOW",
        severity: isBlock ? ([4444, 1337, 5555, 6667].includes(Number(dpt)) ? "CRITICA" : "MEDIA") : "BAJA",
        username: null,
        service: "firewall",
        result: isBlock ? "fallido" : "exitoso",
        details: sanitizeText(`UFW ${action.toUpperCase()} hacia ${dstIp}:${dpt}`, 400),
        log_source: filename
      });
    }
  }

  return { detectedType, totalLines: lines.length, skipped, events: normalized };
}

/**
 * Inserta eventos normalizados en SQLite evitando duplicados exactos.
 */
export function importEventsIntoDb(db, parsed) {
  const checkStmt = db.prepare(
    "SELECT id FROM security_events WHERE timestamp = ? AND source_ip = ? AND service = ? AND details = ? LIMIT 1"
  );
  const insertStmt = db.prepare(`
    INSERT INTO security_events
      (timestamp, source_ip, target_host, event_type, severity, username, service, result, details, log_source, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'NUEVO')
  `);

  let inserted = 0;
  let duplicates = 0;

  for (const ev of parsed.events) {
    const exists = checkStmt.get(ev.timestamp, ev.source_ip, ev.service, ev.details);
    if (exists) {
      duplicates++;
      continue;
    }
    insertStmt.run(
      ev.timestamp,
      ev.source_ip,
      ev.target_host,
      ev.event_type,
      ev.severity,
      ev.username,
      ev.service,
      ev.result,
      ev.details,
      ev.log_source
    );
    inserted++;
  }

  return {
    detectedType: parsed.detectedType,
    totalLines: parsed.totalLines,
    normalizedCount: parsed.events.length,
    insertedCount: inserted,
    duplicatesSkipped: duplicates,
    invalidLinesSkipped: parsed.skipped
  };
}
