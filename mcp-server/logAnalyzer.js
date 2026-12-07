/**
 * Motor defensivo de análisis de logs (SSH/PAM, Nginx/HTTP, UFW Firewall).
 * Identifica patrones sospechosos y los mapea a MITRE ATT&CK y acciones preventivas.
 */
export function analyzeLogContent(rawContent, sourceName = "custom.log") {
  const lines = rawContent
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  const sshFailedByIp = new Map();
  const sshUsersByIp = new Map();
  const web401ByIp = new Map();
  const web404ByIp = new Map();
  const fwPortsByIp = new Map();

  const directFindings = [];
  const ipHitCounter = new Map();

  const bumpIp = (ip, n = 1) => {
    if (!ip) return;
    ipHitCounter.set(ip, (ipHitCounter.get(ip) || 0) + n);
  };

  for (const line of lines) {
    // 1. SSH Failed password
    const sshFail = line.match(
      /Failed password for (?:invalid user )?(\S+) from (\d{1,3}(?:\.\d{1,3}){3})/i
    );
    if (sshFail) {
      const [, user, ip] = sshFail;
      bumpIp(ip);
      if (!sshFailedByIp.has(ip)) sshFailedByIp.set(ip, []);
      sshFailedByIp.get(ip).push(line);
      if (!sshUsersByIp.has(ip)) sshUsersByIp.set(ip, new Set());
      sshUsersByIp.get(ip).add(user);
      continue;
    }

    // 2. Sudo privilege escalation attempt
    if (/sudo\[\d+\]:.*(user NOT in sudoers|incorrect password attempts)/i.test(line)) {
      const userMatch = line.match(/sudo\[\d+\]:\s+(\S+)\s+:/i);
      const cmdMatch = line.match(/COMMAND=(.+)$/i);
      directFindings.push({
        type: "PRIVILEGE_ESCALATION",
        severity: "CRITICA",
        sourceIp: "10.0.1.15 (local)",
        count: 1,
        mitre: "T1548.003 - Sudo and Sudo Caching",
        summary: `Intento no autorizado de escalación con sudo por usuario '${userMatch?.[1] || "desconocido"}' (${cmdMatch?.[1] || "comando restringido"}).`,
        recommendation:
          "Auditar sesión del usuario, revocar permisos temporales y revisar /etc/sudoers bajo mínimo privilegio.",
        sampleLines: [line]
      });
      continue;
    }

    // 3. Firewall UFW BLOCK
    const fwBlock = line.match(
      /\[UFW BLOCK\].*SRC=(\d{1,3}(?:\.\d{1,3}){3})\s+DST=(\d{1,3}(?:\.\d{1,3}){3}).*DPT=(\d+)/i
    );
    if (fwBlock) {
      const [, srcIp, dstIp, dpt] = fwBlock;
      const portNum = Number(dpt);
      bumpIp(srcIp);
      if (!fwPortsByIp.has(srcIp)) fwPortsByIp.set(srcIp, { ports: new Set(), lines: [] });
      fwPortsByIp.get(srcIp).ports.add(portNum);
      fwPortsByIp.get(srcIp).lines.push(line);

      if ([4444, 1337, 5555, 6667].includes(portNum)) {
        directFindings.push({
          type: "SUSPICIOUS_EGRESS_C2",
          severity: "CRITICA",
          sourceIp: srcIp,
          count: 1,
          mitre: "T1071 - Application Layer Protocol (C2)",
          summary: `Conexión bloqueada desde ${srcIp} hacia ${dstIp}:${portNum} (puerto asociado a canales C2 simulados).`,
          recommendation:
            "Aislar preventivamente el host interno origen, inspeccionar procesos activos y validar integridad del sistema.",
          sampleLines: [line]
        });
      }
      continue;
    }

    // 4. Web access logs (Nginx/Apache Combined format)
    const webMatch = line.match(
      /^(\d{1,3}(?:\.\d{1,3}){3})\s+-\s+-\s+\[[^\]]+\]\s+"(\S+)\s+([^"]+)\s+HTTP\/[\d.]+"\s+(\d{3})\s+\d+\s+"[^"]*"\s+"([^"]*)"/
    );
    if (webMatch) {
      const [, ip, method, pathUrl, statusStr, ua] = webMatch;
      const status = Number(statusStr);
      const decoded = `${pathUrl} ${ua}`;

      // SQL Injection
      if (/('|\bOR\b\s+1=1|UNION\s+SELECT|sqlmap|--\s*$)/i.test(decoded)) {
        bumpIp(ip, 2);
        directFindings.push({
          type: "SQL_INJECTION",
          severity: "CRITICA",
          sourceIp: ip,
          count: 1,
          mitre: "T1190 - Exploit Public-Facing Application",
          summary: `Intento de Inyección SQL (${method} ${pathUrl}) con estado HTTP ${status} (UA: ${ua}).`,
          recommendation:
            "Verificar que el endpoint usa consultas parametrizadas, mantener bloqueo WAF activo y revisar logs de BD.",
          sampleLines: [line]
        });
      }

      // Path Traversal
      if (/(\.\.\/|\.\.\\|\/etc\/passwd|\/etc\/shadow)/i.test(pathUrl)) {
        bumpIp(ip, 2);
        directFindings.push({
          type: "PATH_TRAVERSAL",
          severity: "ALTA",
          sourceIp: ip,
          count: 1,
          mitre: "T1190 - Exploit Public-Facing Application",
          summary: `Intento de Path Traversal hacia '${pathUrl}' (HTTP ${status}).`,
          recommendation:
            "Validar nombres de archivo con allowlist estricta y normalización de rutas en el backend.",
          sampleLines: [line]
        });
      }

      // XSS
      if (/(<script|javascript:|onerror=|document\.cookie)/i.test(pathUrl)) {
        bumpIp(ip);
        directFindings.push({
          type: "XSS_ATTEMPT",
          severity: "MEDIA",
          sourceIp: ip,
          count: 1,
          mitre: "T1189 - Drive-by Compromise / XSS",
          summary: `Payload potencial de Cross-Site Scripting (XSS) en '${pathUrl}' (HTTP ${status}).`,
          recommendation:
            "Aplicar sanitización de salida HTML y cabecera estricta Content-Security-Policy (CSP).",
          sampleLines: [line]
        });
      }

      // HTTP 401 Burst (API Brute Force)
      if (status === 401) {
        bumpIp(ip);
        if (!web401ByIp.has(ip)) web401ByIp.set(ip, []);
        web401ByIp.get(ip).push(line);
      }

      // HTTP 404 / Scanner (Nikto, .env, .git, wp-admin)
      if (status === 404 || /nikto|acunetix|gobuster|dirbuster/i.test(ua)) {
        bumpIp(ip);
        if (!web404ByIp.has(ip)) web404ByIp.set(ip, []);
        web404ByIp.get(ip).push(line);
      }
    }
  }

  // Correlated findings from counters
  const findings = [...directFindings];

  for (const [ip, failedLines] of sshFailedByIp.entries()) {
    const users = Array.from(sshUsersByIp.get(ip) || []);
    if (failedLines.length >= 5) {
      const isSpray = users.length >= 5 && failedLines.length <= users.length + 1;
      findings.push({
        type: isSpray ? "PASSWORD_SPRAYING" : "SSH_BRUTE_FORCE",
        severity: failedLines.length >= 10 ? "CRITICA" : "ALTA",
        sourceIp: ip,
        count: failedLines.length,
        mitre: isSpray ? "T1110.003 - Password Spraying" : "T1110.001 - Brute Force",
        summary: isSpray
          ? `Patrón de Password Spraying desde ${ip}: ${failedLines.length} intentos sobre ${users.length} cuentas distintas (${users.slice(0, 5).join(", ")}).`
          : `Ataque de Fuerza Bruta SSH desde ${ip}: ${failedLines.length} intentos fallidos sobre cuentas [${users.slice(0, 5).join(", ")}].`,
        recommendation:
          "Bloquear IP con Fail2Ban, deshabilitar PasswordAuthentication y PermitRootLogin en sshd_config y activar MFA.",
        sampleLines: failedLines.slice(0, 3)
      });
    }
  }

  for (const [ip, lines401] of web401ByIp.entries()) {
    if (lines401.length >= 5) {
      findings.push({
        type: "API_BRUTE_FORCE",
        severity: "ALTA",
        sourceIp: ip,
        count: lines401.length,
        mitre: "T1110 - Brute Force",
        summary: `Ráfaga de ${lines401.length} errores HTTP 401 consecutivos desde ${ip} contra endpoint de autenticación.`,
        recommendation:
          "Implementar rate-limiting por IP/usuario, bloqueo progresivo (exponential backoff) y alertas SIEM.",
        sampleLines: lines401.slice(0, 3)
      });
    }
  }

  for (const [ip, lines404] of web404ByIp.entries()) {
    if (lines404.length >= 4) {
      findings.push({
        type: "WEB_RECON_SCANNER",
        severity: "MEDIA",
        sourceIp: ip,
        count: lines404.length,
        mitre: "T1595.003 - Active Scanning: Wordlist Scanning",
        summary: `Escaneo automatizado de rutas sensibles desde ${ip} (${lines404.length} sondas hacia .env, .git, wp-admin, etc.).`,
        recommendation:
          "Confirmar que archivos sensibles no existen en el docroot público y bloquear scanners conocidos en WAF.",
        sampleLines: lines404.slice(0, 3)
      });
    }
  }

  for (const [ip, data] of fwPortsByIp.entries()) {
    if (data.ports.size >= 5) {
      const sortedPorts = Array.from(data.ports).sort((a, b) => a - b);
      findings.push({
        type: "PORT_SCAN",
        severity: "MEDIA",
        sourceIp: ip,
        count: data.ports.size,
        mitre: "T1046 - Network Service Discovery",
        summary: `Escaneo de puertos TCP SYN desde ${ip}: ${data.ports.size} puertos distintos bloqueados (${sortedPorts.join(", ")}).`,
        recommendation:
          "Mantener política DENY por defecto en firewall perimetral y aplicar bloqueo temporal automático ante port-scans.",
        sampleLines: data.lines.slice(0, 3)
      });
    }
  }

  // Sort findings by severity weight
  const weight = { CRITICA: 4, ALTA: 3, MEDIA: 2, BAJA: 1 };
  findings.sort((a, b) => (weight[b.severity] || 0) - (weight[a.severity] || 0));

  const topIps = Array.from(ipHitCounter.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([ip, hits]) => ({ ip, hits }));

  const severityCounts = { CRITICA: 0, ALTA: 0, MEDIA: 0, BAJA: 0 };
  for (const f of findings) {
    if (severityCounts[f.severity] !== undefined) severityCounts[f.severity]++;
  }

  return {
    source: sourceName,
    analyzedAt: new Date().toISOString(),
    totalLines: lines.length,
    findingsCount: findings.length,
    severityCounts,
    topIps,
    findings
  };
}
