import { basename, resolve, sep } from "node:path";

const IPV4_REGEX =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

const OFFENSIVE_PATTERNS = [
  /\b(nmap\s+-sS|metasploit|msfconsole|hydra\s+-|sqlmap\s+-u|exploit\s+target|ddos|dos\s+attack|ransomware|reverse\s+shell)\b/i
];

/**
 * Valida un nombre de archivo para evitar Path Traversal (CWE-22).
 */
export function assertSafeFilename(filename, allowedExtensions = [".log", ".md"]) {
  if (typeof filename !== "string" || filename.trim().length === 0) {
    throw new Error("Nombre de archivo inválido o vacío.");
  }
  const clean = filename.trim();
  if (
    clean.includes("..") ||
    clean.includes("/") ||
    clean.includes("\\") ||
    clean.includes("\0")
  ) {
    throw new Error(
      `Acceso bloqueado por seguridad: intento de Path Traversal detectado en "${filename}".`
    );
  }
  if (basename(clean) !== clean) {
    throw new Error(`Nombre de archivo no permitido: "${filename}".`);
  }
  const lower = clean.toLowerCase();
  const validExt = allowedExtensions.some((ext) => lower.endsWith(ext));
  if (!validExt) {
    throw new Error(
      `Extensión no permitida para "${filename}". Extensiones válidas: ${allowedExtensions.join(", ")}`
    );
  }
  return clean;
}

/**
 * Resuelve la ruta asegurando estrictamente que permanezca dentro del directorio base.
 */
export function resolveWithinDir(baseDir, filename, allowedExtensions) {
  const safeName = assertSafeFilename(filename, allowedExtensions);
  const absBase = resolve(baseDir);
  const absTarget = resolve(absBase, safeName);
  if (!absTarget.startsWith(absBase + sep)) {
    throw new Error("Acceso denegado: ruta fuera del directorio autorizado.");
  }
  return absTarget;
}

/**
 * Valida estrictamente formato IPv4.
 */
export function isValidIPv4(ip) {
  return typeof ip === "string" && IPV4_REGEX.test(ip.trim());
}

/**
 * Clasifica el ámbito de red de una IPv4 (Privada, Simulación RFC5737, Loopback o Pública).
 */
export function classifyIpScope(ip) {
  const parts = ip.split(".").map(Number);
  const [a, b, c] = parts;
  if (a === 127) return { scope: "LOOPBACK", routable: false, label: "Loopback Local (RFC 1122)" };
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) {
    return { scope: "PRIVATE_LAN", routable: false, label: "Red Privada Interna (RFC 1918)" };
  }
  if (
    (a === 192 && b === 0 && c === 2) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113)
  ) {
    return { scope: "SIMULATION_TESTNET", routable: false, label: "Rango de Documentación/Laboratorio (RFC 5737)" };
  }
  return { scope: "PUBLIC", routable: true, label: "IP Pública Enrutable" };
}

/**
 * Guardia defensiva: rechaza solicitudes con intención ofensiva.
 */
export function assertDefensiveOnly(text) {
  if (typeof text !== "string") return;
  for (const rx of OFFENSIVE_PATTERNS) {
    if (rx.test(text)) {
      throw new Error(
        "Política defensiva CyberGuard: solo se permiten operaciones de monitoreo, análisis defensivo y respuesta a incidentes sobre datos autorizados."
      );
    }
  }
}

export function sanitizeText(value, maxLen = 1000) {
  if (typeof value !== "string") return "";
  return value.replace(/\0/g, "").trim().slice(0, maxLen);
}
