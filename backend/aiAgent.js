import { mcpClient } from "./mcpClient.js";

/**
 * Agente IA multi-proveedor para CyberGuard.
 *
 * Casi todos los proveedores actuales (Groq, OpenAI, Gemini, OpenRouter, DeepSeek, Mistral,
 * Ollama, LM Studio...) exponen la API "Chat Completions" compatible con OpenAI, así que un
 * único adaptador genérico sirve para todos; solo cambian la URL base, la llave y el modelo.
 * Anthropic (Claude) usa su API nativa de Messages.
 *
 * SEGURIDAD: las llaves API y las URL base se leen SOLO de variables de entorno (.env).
 * Desde la interfaz web únicamente se puede elegir proveedor y modelo, nunca llaves ni URLs,
 * para evitar que alguien redirija la llave a un servidor ajeno (exfiltración / SSRF).
 */

const SYSTEM_PROMPT = `Eres CyberGuard AI, un analista SOC defensivo (Blue Team) experto en ciberseguridad conectado a un servidor real del protocolo MCP (Model Context Protocol).

REGLAS ESTRICTAS:
1. SIEMPRE usa las herramientas MCP reales disponibles para consultar logs, eventos SQLite, IPs, incidentes o generar reportes. Nunca inventes datos ni simules resultados sin invocar herramientas.
2. Enfoque 100% DEFENSIVO y autorizado: nunca propongas ni ejecutes acciones ofensivas, exploits ni ataques.
3. Responde en español claro, técnico y estructurado, y SÉ CONCISO: máximo unas 250 palabras, con listas cortas, severidades y 3-5 recomendaciones preventivas concretas. Evita tablas de más de 6 filas.
4. Menciona brevemente qué datos reales arrojó cada herramienta MCP invocada.`;

/** Catálogo de proveedores. `kind: "openai"` = API compatible con OpenAI. */
export const PROVIDERS = {
  groq: {
    label: "Groq",
    kind: "openai",
    baseUrl: "https://api.groq.com/openai/v1",
    model: "openai/gpt-oss-120b",
    keyEnv: "GROQ_API_KEY"
  },
  openai: {
    label: "OpenAI",
    kind: "openai",
    baseUrl: "https://api.openai.com/v1",
    model: "gpt-4o-mini",
    keyEnv: "OPENAI_API_KEY"
  },
  gemini: {
    label: "Google Gemini",
    kind: "openai",
    baseUrl: "https://generativelanguage.googleapis.com/v1beta/openai",
    model: "gemini-2.5-flash",
    keyEnv: "GEMINI_API_KEY"
  },
  anthropic: {
    label: "Anthropic Claude",
    kind: "anthropic",
    baseUrl: "https://api.anthropic.com/v1",
    model: "claude-sonnet-5-5",
    keyEnv: "ANTHROPIC_API_KEY"
  },
  openrouter: {
    label: "OpenRouter",
    kind: "openai",
    baseUrl: "https://openrouter.ai/api/v1",
    model: "openai/gpt-oss-120b",
    keyEnv: "OPENROUTER_API_KEY"
  },
  deepseek: {
    label: "DeepSeek",
    kind: "openai",
    baseUrl: "https://api.deepseek.com/v1",
    model: "deepseek-chat",
    keyEnv: "DEEPSEEK_API_KEY"
  },
  mistral: {
    label: "Mistral",
    kind: "openai",
    baseUrl: "https://api.mistral.ai/v1",
    model: "mistral-small-latest",
    keyEnv: "MISTRAL_API_KEY"
  },
  ollama: {
    label: "Ollama (local)",
    kind: "openai",
    baseUrl: "http://localhost:11434/v1",
    model: "qwen2.5:7b",
    keyEnv: null,
    local: true
  },
  lmstudio: {
    label: "LM Studio (local)",
    kind: "openai",
    baseUrl: "http://localhost:1234/v1",
    model: "local-model",
    keyEnv: null,
    local: true
  },
  custom: {
    label: "Personalizado (compatible OpenAI)",
    kind: "openai",
    baseUrl: "",
    model: "",
    keyEnv: "AI_API_KEY"
  },
  local: {
    label: "Orquestador local (sin IA)",
    kind: "local",
    baseUrl: "",
    model: "CyberGuard-MCP-Orchestrator",
    keyEnv: null
  }
};

/** Orden de detección cuando AI_PROVIDER=auto. */
const AUTO_ORDER = ["groq", "gemini", "anthropic", "openai", "openrouter", "deepseek", "mistral", "custom"];

const MAX_STEPS = 6;
const MAX_TOOL_RESULT_CHARS = 2500; // evita agotar los límites de tokens por minuto (p. ej. tier gratis de Groq)
const MAX_COMPLETION_TOKENS = Number(process.env.AI_MAX_TOKENS || 1400);
const MODEL_NAME_RX = /^[\w.:\/@-]{1,120}$/;

const env = (name) => (name ? String(process.env[name] || "").trim() : "");

// Estado en memoria: solo proveedor y modelo elegidos (nunca llaves).
const runtimeState = {
  provider: (process.env.AI_PROVIDER || "auto").trim().toLowerCase(),
  modelOverrides: {} // { [providerId]: modelo elegido desde la UI }
};

function providerBaseUrl(id) {
  const p = PROVIDERS[id];
  const override = env("AI_BASE_URL");
  // AI_BASE_URL aplica al proveedor "custom" o a cualquiera si se quiere apuntar a un proxy propio
  if (override && (id === "custom" || env("AI_PROVIDER").toLowerCase() === id)) {
    return override.replace(/\/$/, "");
  }
  if (id === "ollama" && env("OLLAMA_URL")) return `${env("OLLAMA_URL").replace(/\/$/, "")}/v1`;
  return p.baseUrl;
}

function providerKey(id) {
  // Cada proveedor usa SOLO su propia variable: la llave de uno nunca se envía a otro.
  return env(PROVIDERS[id].keyEnv);
}

function providerModel(id) {
  if (runtimeState.modelOverrides[id]) return runtimeState.modelOverrides[id];
  if (env("AI_MODEL") && (process.env.AI_PROVIDER || "").toLowerCase() === id) return env("AI_MODEL");
  if (id === "ollama" && env("OLLAMA_MODEL")) return env("OLLAMA_MODEL");
  return PROVIDERS[id].model;
}

function isConfigured(id) {
  const p = PROVIDERS[id];
  if (!p) return false;
  if (p.kind === "local" || p.local) return true;
  if (id === "custom") return Boolean(providerBaseUrl("custom") && providerKey("custom"));
  return Boolean(providerKey(id));
}

async function checkOllamaAvailable() {
  try {
    const host = providerBaseUrl("ollama").replace(/\/v1$/, "");
    const res = await fetch(`${host}/api/tags`, { signal: AbortSignal.timeout(1500) });
    if (!res.ok) return false;
    await res.json();
    return true;
  } catch {
    return false;
  }
}

async function resolveProvider() {
  const wanted = runtimeState.provider;
  if (wanted !== "auto") return PROVIDERS[wanted] ? wanted : "local";
  for (const id of AUTO_ORDER) if (isConfigured(id)) return id;
  if (await checkOllamaAvailable()) return "ollama";
  return "local";
}

export async function getAiStatus() {
  const active = await resolveProvider();
  return {
    configuredProvider: runtimeState.provider,
    activeProvider: active,
    activeLabel: PROVIDERS[active].label,
    activeModel: providerModel(active),
    providers: Object.entries(PROVIDERS).map(([id, p]) => ({
      id,
      label: p.label,
      model: providerModel(id),
      configured: isConfigured(id),
      needsKey: Boolean(p.keyEnv) && !p.local,
      keyEnv: p.keyEnv
    }))
  };
}

/**
 * Cambia proveedor y/o modelo en caliente. NO acepta llaves ni URLs (solo vía .env).
 */
export async function updateAiConfig(patch = {}) {
  if (patch.provider !== undefined) {
    const id = String(patch.provider).trim().toLowerCase();
    if (id !== "auto" && !PROVIDERS[id]) throw new Error(`Proveedor desconocido: "${id}".`);
    if (id !== "auto" && !isConfigured(id)) {
      throw new Error(
        `El proveedor "${PROVIDERS[id].label}" no está configurado. Defina ${PROVIDERS[id].keyEnv || "AI_BASE_URL"} en el archivo .env y reinicie el servidor.`
      );
    }
    runtimeState.provider = id;
  }
  if (patch.model !== undefined && patch.model !== null && String(patch.model).trim() !== "") {
    const model = String(patch.model).trim();
    if (!MODEL_NAME_RX.test(model)) throw new Error("Nombre de modelo inválido.");
    const target = await resolveProvider();
    if (target !== "local") runtimeState.modelOverrides[target] = model;
  }
  return getAiStatus();
}

/** Limpia el JSON Schema de MCP para proveedores estrictos (Gemini rechaza $schema/additionalProperties). */
function cleanSchema(schema) {
  if (Array.isArray(schema)) return schema.map(cleanSchema);
  if (!schema || typeof schema !== "object") return schema;
  const out = {};
  for (const [k, v] of Object.entries(schema)) {
    if (k === "$schema" || k === "additionalProperties") continue;
    out[k] = cleanSchema(v);
  }
  if (out.type === "object" && !out.properties) out.properties = {};
  return out;
}

function truncate(text) {
  return text.length > MAX_TOOL_RESULT_CHARS
    ? `${text.slice(0, MAX_TOOL_RESULT_CHARS)}\n...[resultado truncado: ${text.length} caracteres en total]`
    : text;
}

/** Ejecuta una tool MCP real y registra la llamada para el panel de trazabilidad. */
async function execMcpTool(name, args, toolCallsLog) {
  try {
    const exec = await mcpClient.callTool(name, args || {}, "AI_AGENT");
    toolCallsLog.push({ tool: name, args: args || {}, status: "OK", durationMs: exec.durationMs, summary: exec.raw.slice(0, 200) });
    return truncate(exec.raw);
  } catch (err) {
    toolCallsLog.push({ tool: name, args: args || {}, status: "ERROR", durationMs: 0, summary: err.message });
    return JSON.stringify({ error: err.message });
  }
}

/** Traduce errores HTTP del proveedor a mensajes claros en español. */
function providerError(label, status, data, headers) {
  const detail = data?.error?.message || data?.message || (typeof data?.error === "string" ? data.error : "") || "";
  if (status === 401 || status === 403) return new Error(`${label}: llave API inválida o sin permisos (${status}). ${detail}`);
  if (status === 404) return new Error(`${label}: modelo o endpoint no encontrado (404). Revise el nombre del modelo. ${detail}`);
  if (status === 429) {
    const wait = headers?.get?.("retry-after");
    return new Error(`${label}: límite de uso alcanzado (429)${wait ? `, reintente en ${wait} s` : ""}. ${detail}`);
  }
  return new Error(`${label} HTTP ${status}: ${detail || "error desconocido"}`);
}

/** Algunos modelos locales devuelven la llamada a herramienta como JSON en el texto. */
function extractJsonToolCallFromText(content, validToolNames) {
  if (!content || typeof content !== "string") return null;
  const trimmed = content.trim();
  const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenced ? fenced[1].trim() : trimmed;
  if (!candidate.startsWith("{")) return null;
  try {
    const parsed = JSON.parse(candidate);
    if (parsed && typeof parsed.name === "string" && validToolNames.has(parsed.name)) {
      return {
        id: `inline_${Date.now()}`,
        type: "function",
        function: { name: parsed.name, arguments: JSON.stringify(parsed.arguments || parsed.parameters || {}) }
      };
    }
  } catch {
    return null;
  }
  return null;
}

/* ── ADAPTADOR GENÉRICO COMPATIBLE CON OPENAI (Groq, OpenAI, Gemini, OpenRouter, Ollama, ...) ── */
async function runOpenAiCompatibleAgent(providerId, message, history, mcpTools, toolCallsLog) {
  const p = PROVIDERS[providerId];
  const baseUrl = providerBaseUrl(providerId);
  const apiKey = providerKey(providerId);
  const model = providerModel(providerId);
  if (!baseUrl) throw new Error(`${p.label}: falta AI_BASE_URL en el archivo .env.`);
  if (!model) throw new Error(`${p.label}: falta AI_MODEL en el archivo .env.`);

  const validToolNames = new Set(mcpTools.map((t) => t.name));
  const tools = mcpTools.map((t) => ({
    type: "function",
    function: {
      name: t.name,
      description: t.description || t.name,
      parameters: cleanSchema(t.inputSchema || { type: "object", properties: {} })
    }
  }));

  const messages = [
    { role: "system", content: SYSTEM_PROMPT },
    ...history.slice(-6).map((m) => ({ role: m.role === "assistant" ? "assistant" : "user", content: String(m.content || "") })),
    { role: "user", content: message }
  ];

  const callModel = async (toolChoice) => {
    const headers = { "Content-Type": "application/json" };
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
    // max_tokens acotado: los proveedores con límite de tokens/minuto (Groq gratis: 8.000 TPM) cuentan lo reservado.
    const body = { model, messages, temperature: 0.2, max_tokens: MAX_COMPLETION_TOKENS };
    // Modelos de razonamiento gpt-oss: razonamiento "low" gasta muchos menos tokens y responde más rápido.
    if (/gpt-oss/i.test(model)) body.reasoning_effort = "low";
    if (toolChoice !== "none") {
      body.tools = tools;
      body.tool_choice = toolChoice;
    }
    let toolGenRetried = false;
    let networkRetried = false;
    for (let attempt = 0; attempt < 4; attempt++) {
      let res;
      try {
        res = await fetch(`${baseUrl}/chat/completions`, {
          method: "POST",
          headers,
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(p.local ? 90000 : 45000)
        });
      } catch (err) {
        // Fallo de red momentáneo ("fetch failed"): un reintento.
        if (!networkRetried) {
          networkRetried = true;
          console.log(`[${p.label}] Fallo de red (${err.message}); reintentando...`);
          await new Promise((r) => setTimeout(r, 1500));
          continue;
        }
        throw new Error(`${p.label}: sin conexión con el proveedor (${err.message}).`);
      }
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        if (data.usage) console.log(`[${p.label}] tokens: entrada ${data.usage.prompt_tokens}, salida ${data.usage.completion_tokens}`);
        return data;
      }
      // Groq devuelve 400 "Invalid tool call generated" si el modelo genera mal la llamada: se reintenta una vez.
      const failedToolGen = res.status === 400 && /tool call|failed_generation|tool_use_failed/i.test(JSON.stringify(data));
      if (failedToolGen && !toolGenRetried) {
        toolGenRetried = true;
        continue;
      }
      // 429 por límite de tokens/minuto (tier gratis): esperar lo que indica el proveedor (máx. 40 s) y reintentar.
      if (res.status === 429 && attempt < 3) {
        const hinted =
          Number(res.headers.get("retry-after")) ||
          Number(String(data?.error?.message || "").match(/try again in ([\d.]+)s/i)?.[1]) ||
          8;
        if (hinted <= 40) {
          console.log(`[${p.label}] Límite por minuto alcanzado; reintentando en ${Math.ceil(hinted)} s...`);
          await new Promise((r) => setTimeout(r, Math.ceil(hinted * 1000) + 500));
          continue;
        }
      }
      throw providerError(p.label, res.status, data, res.headers);
    }
    throw new Error(`${p.label}: no respondió tras varios reintentos.`);
  };

  for (let step = 0; step < MAX_STEPS; step++) {
    const data = await callModel("auto");
    const msg = data.choices?.[0]?.message;
    if (!msg) throw new Error(`${p.label}: respuesta vacía del modelo.`);

    let toolCalls = Array.isArray(msg.tool_calls) ? msg.tool_calls : [];
    if (toolCalls.length === 0) {
      const inline = extractJsonToolCallFromText(msg.content, validToolNames);
      if (inline) toolCalls = [inline];
    }

    if (toolCalls.length === 0) {
      const cut =
        data.choices?.[0]?.finish_reason === "length"
          ? "\n\n_(Respuesta recortada por el límite de tokens configurado.)_"
          : "";
      return { reply: (msg.content || "") + cut, provider: providerId, providerLabel: p.label, model };
    }

    messages.push({ role: "assistant", content: msg.content || null, tool_calls: toolCalls });
    for (const tc of toolCalls) {
      let args = {};
      try {
        args = typeof tc.function.arguments === "string" ? JSON.parse(tc.function.arguments || "{}") : tc.function.arguments || {};
      } catch {
        args = {};
      }
      const name = tc.function.name;
      const out = validToolNames.has(name)
        ? await execMcpTool(name, args, toolCallsLog)
        : JSON.stringify({ error: `La herramienta "${name}" no existe en el servidor MCP.` });
      messages.push({ role: "tool", tool_call_id: tc.id, content: out });
    }
  }

  // Se agotaron los pasos: pedir el resumen final sin más herramientas.
  const final = await callModel("none");
  return {
    reply: final.choices?.[0]?.message?.content || "Se completaron las consultas MCP. Revise el panel de trazabilidad.",
    provider: providerId,
    providerLabel: p.label,
    model
  };
}

/* ── ADAPTADOR NATIVO ANTHROPIC (Claude Messages API) ── */
async function runAnthropicAgent(message, history, mcpTools, toolCallsLog) {
  const p = PROVIDERS.anthropic;
  const model = providerModel("anthropic");
  const tools = mcpTools.map((t) => ({
    name: t.name,
    description: t.description || t.name,
    input_schema: cleanSchema(t.inputSchema || { type: "object", properties: {} })
  }));

  const messages = [
    ...history.slice(-6).map((m) => ({ role: m.role === "assistant" ? "assistant" : "user", content: String(m.content || "") })),
    { role: "user", content: message }
  ];

  for (let step = 0; step < MAX_STEPS; step++) {
    const res = await fetch(`${providerBaseUrl("anthropic")}/messages`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": providerKey("anthropic"),
        "anthropic-version": "2023-06-01"
      },
      body: JSON.stringify({ model, max_tokens: 2048, system: SYSTEM_PROMPT, tools, messages }),
      signal: AbortSignal.timeout(60000)
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw providerError(p.label, res.status, data, res.headers);

    messages.push({ role: "assistant", content: data.content });
    const toolUses = (data.content || []).filter((b) => b.type === "tool_use");
    if (toolUses.length === 0) {
      const reply = (data.content || []).filter((b) => b.type === "text").map((b) => b.text).join("\n");
      return { reply, provider: "anthropic", providerLabel: p.label, model };
    }

    const toolResults = [];
    for (const tu of toolUses) {
      const out = await execMcpTool(tu.name, tu.input || {}, toolCallsLog);
      toolResults.push({ type: "tool_result", tool_use_id: tu.id, content: out });
    }
    messages.push({ role: "user", content: toolResults });
  }

  return { reply: "Análisis completado mediante Claude + MCP.", provider: "anthropic", providerLabel: p.label, model };
}

/* ── 5. SMART LOCAL MCP ORCHESTRATOR (100% REAL MCP TOOL CALLS, ZERO API KEY REQUIRED) ── */
async function runLocalMcpOrchestrator(message, toolCallsLog) {
  const lower = message.toLowerCase();
  const ipMatch = message.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);

  const execTool = async (name, args = {}) => {
    const res = await mcpClient.callTool(name, args, "AI_AGENT");
    toolCallsLog.push({
      tool: name,
      args,
      status: "OK",
      durationMs: res.durationMs,
      summary: res.raw.slice(0, 200)
    });
    return res.data;
  };

  // 1. Generar reporte ejecutivo
  if (/(reporte|informe|resumen ejecutivo)/i.test(lower)) {
    const rep = await execTool("generar_reporte_seguridad", {
      titulo: "Reporte Ejecutivo SOC CyberGuard",
      incluir_logs: true
    });
    return {
      reply: `He generado un nuevo reporte ejecutivo en vivo usando la herramienta MCP **\`generar_reporte_seguridad\`**.\n\n- **Archivo:** \`${rep.filename}\`\n- **MCP Resource URI:** \`${rep.resourceUri}\`\n\nPuedes abrirlo inmediatamente en la pestaña **Playbooks & Reportes** o descargarlo.\n\n---\n${rep.markdown.slice(0, 1200)}...`,
      provider: "local",
      model: "CyberGuard-MCP-Orchestrator"
    };
  }

  // 2. Registrar incidente desde lenguaje natural
  if (/(crear|registra|nuevo|abrir)\s+.*(incidente|alerta|ticket)/i.test(lower)) {
    const sev = /cr[ií]tic/i.test(lower) ? "CRITICA" : /alta/i.test(lower) ? "ALTA" : /baja/i.test(lower) ? "BAJA" : "MEDIA";
    const ip = ipMatch?.[1] || "203.0.113.45";
    const created = await execTool("registrar_incidente", {
      titulo: `Alerta defensiva registrada desde Asistente IA (${ip})`,
      categoria: /ssh|bruta/i.test(lower) ? "Fuerza Bruta SSH" : /sql|web/i.test(lower) ? "Ataque Web OWASP" : "Actividad Sospechosa",
      severidad: sev,
      ip_origen: ip,
      tactica_mitre: /ssh|bruta/i.test(lower) ? "T1110 - Brute Force" : "T1190 - Exploit Public-Facing App",
      descripcion: `Incidente generado a partir de solicitud del analista: "${message.slice(0, 220)}"`,
      recomendacion: "Aplicar contención preventiva sobre la IP origen, revisar logs correlacionados y seguir el playbook NIST SP 800-61."
    });
    return {
      reply: `Incidente registrado en SQLite mediante \`registrar_incidente\`:\n\n- **Código:** \`${created.incident.code}\`\n- **Severidad:** **${created.incident.severity}**\n- **IP Origen:** \`${created.incident.source_ip}\`\n- **Estado inicial:** \`${created.incident.status}\`\n- **Recomendación:** ${created.incident.recommendation}\n\nYa aparece en la vista de Incidentes.`,
      provider: "local",
      model: "CyberGuard-MCP-Orchestrator"
    };
  }

  // 3. Investigar una IP específica
  if (ipMatch && /(ip|investiga|consulta|analiza|riesgo|reputaci|qu[eé]\s+hizo|geoloc)/i.test(lower)) {
    const ip = ipMatch[1];
    const info = await execTool("consultar_ip", { ip });
    const osintLine = info.externalOsint && !info.externalOsint.unavailable
      ? `- **OSINT Público (ip-api.com):** ${info.externalOsint.city}, ${info.externalOsint.country} | ISP: ${info.externalOsint.isp} (${info.externalOsint.asn})`
      : `- **Ámbito de red:** ${info.networkScope.label}`;

    return {
      reply: `### Consulta de IP \`${info.ip}\` (\`consultar_ip\`)\n\n- **Nivel de riesgo:** **${info.riskAssessment.level} (${info.riskAssessment.score}/100)**\n${osintLine}\n- **Eventos en SQLite:** ${info.localActivity.eventsCount} | **Incidentes asociados:** ${info.localActivity.incidentsCount}\n${info.localIntelligence ? `- **Clasificación local:** \`${info.localIntelligence.classification}\` — ${info.localIntelligence.notes}\n` : ""}\n**Recomendación preventiva:**\n${info.defensiveRecommendation}`,
      provider: "local",
      model: "CyberGuard-MCP-Orchestrator"
    };
  }

  // 4. Análisis de logs específicos (SSH / Web / Firewall)
  if (/(log|ssh|auth|web|nginx|sqli|sql|xss|firewall|ufw|puerto|fuerza bruta)/i.test(lower)) {
    const archivo = /web|nginx|sql|xss|nikto|owasp/i.test(lower)
      ? "web-access.log"
      : /firewall|ufw|puerto|scan/i.test(lower)
      ? "firewall.log"
      : /ssh|auth|bruta|sudo|contrase/i.test(lower)
      ? "auth.log"
      : undefined;

    const analysis = await execTool("analizar_logs", archivo ? { archivo } : {});
    const topFindings = analysis.findings
      .slice(0, 5)
      .map(
        (f, idx) =>
          `${idx + 1}. **[${f.severity}] ${f.type}** (\`${f.sourceIp}\` · ${f.mitre})\n   - ${f.summary}\n   - *Mitigación:* ${f.recommendation}`
      )
      .join("\n");

    return {
      reply: `### Análisis de Logs (\`analizar_logs\`)\n\n- **Fuente:** \`${analysis.source}\`\n- **Líneas procesadas:** ${analysis.totalLines}\n- **Hallazgos detectados:** **${analysis.findingsCount}** (Críticas: ${analysis.severityCounts.CRITICA}, Altas: ${analysis.severityCounts.ALTA}, Medias: ${analysis.severityCounts.MEDIA})\n\n${topFindings || "No se detectaron patrones maliciosos en este archivo."}`,
      provider: "local",
      model: "CyberGuard-MCP-Orchestrator"
    };
  }

  // 5. Consultar incidentes
  if (/(incidente|ticket|abierto|pendiente|alerta)/i.test(lower)) {
    const estado = /abierto/i.test(lower) ? "ABIERTO" : /resuelto/i.test(lower) ? "RESUELTO" : undefined;
    const data = await execTool("listar_incidentes", estado ? { estado } : {});
    const list = data.incidents
      .map((i) => `- **\`${i.code}\`** [${i.severity} · ${i.status}] **${i.title}** (IP: \`${i.source_ip || "N/A"}\`)`)
      .join("\n");
    return {
      reply: `### Incidentes registrados (\`listar_incidentes\`)\n\nSe encontraron **${data.total}** incidente(s):\n\n${list}`,
      provider: "local",
      model: "CyberGuard-MCP-Orchestrator"
    };
  }

  // 6. Consultar playbooks (MCP Resource!)
  if (/(playbook|gu[ií]a|procedimiento|nist|recomendaci)/i.test(lower)) {
    const uri = /web|owasp|sql/i.test(lower)
      ? "cyberguard://playbooks/ataques-web-owasp.md"
      : /nist|ciclo|respuesta/i.test(lower)
      ? "cyberguard://playbooks/respuesta-incidentes-nist.md"
      : "cyberguard://playbooks/fuerza-bruta-ssh.md";
    const resource = await mcpClient.readResource(uri, "AI_AGENT");
    toolCallsLog.push({
      tool: `resources/read -> ${uri}`,
      args: { uri },
      status: "OK",
      durationMs: resource.durationMs,
      summary: `${resource.mimeType} (${resource.text.length} bytes)`
    });
    return {
      reply: `### Playbook recuperado (\`${uri}\`)\n\n${resource.text}`,
      provider: "local",
      model: "CyberGuard-MCP-Orchestrator"
    };
  }

  // 7. Por defecto: correlación global defensiva
  const corr = await execTool("detectar_patrones_sospechosos", { umbral_intentos: 3 });
  const inc = await execTool("listar_incidentes", { estado: "ABIERTO" });
  const ipsText = corr.dbPatterns.repeatedOffenderIps
    .slice(0, 5)
    .map((x) => `- \`${x.source_ip}\`: **${x.total_events} eventos** (${x.event_types}) — Severidad máx: **${x.max_severity}**`)
    .join("\n");

  return {
    reply: `### Diagnóstico del SOC CyberGuard\n\nResultados de **\`detectar_patrones_sospechosos\`** y **\`listar_incidentes\`**:\n\n**1. IPs con actividad repetida:**\n${ipsText}\n\n**2. Hallazgos en logs (${corr.logCorrelation.filesScanned.join(", ")}):** **${corr.logCorrelation.totalFindings}** amenazas.\n**3. Incidentes abiertos:** **${inc.total}**\n${inc.incidents.map((i) => `- \`${i.code}\` [${i.severity}]: ${i.title}`).join("\n")}\n\n**4. Recomendaciones preventivas:**\n${corr.defensiveRecommendations.map((r, i) => `${i + 1}. ${r}`).join("\n")}`,
    provider: "local",
    model: "CyberGuard-MCP-Orchestrator"
  };
}

export async function runAiChat(message, history = []) {
  const providerId = await resolveProvider();
  const mcpTools = await mcpClient.listTools("AI_AGENT");
  const toolCallsLog = [];

  try {
    let result;
    if (providerId === "local") {
      result = await runLocalMcpOrchestrator(message, toolCallsLog);
      result.providerLabel = PROVIDERS.local.label;
    } else if (PROVIDERS[providerId].kind === "anthropic") {
      result = await runAnthropicAgent(message, history, mcpTools, toolCallsLog);
    } else {
      result = await runOpenAiCompatibleAgent(providerId, message, history, mcpTools, toolCallsLog);
    }
    return { ...result, toolCallsExecuted: toolCallsLog };
  } catch (err) {
    console.error(`[AI Provider ${providerId} Error]:`, err.message);
    // Respaldo opcional al orquestador local (AI_FALLBACK_LOCAL=false lo desactiva, útil en la sustentación
    // para demostrar que las respuestas vienen del modelo real y no de reglas).
    if (String(process.env.AI_FALLBACK_LOCAL || "true").toLowerCase() === "false") throw err;
    const fallback = await runLocalMcpOrchestrator(message, toolCallsLog);
    return {
      ...fallback,
      providerLabel: PROVIDERS.local.label,
      warning: `El proveedor '${PROVIDERS[providerId].label}' devolvió error (${err.message}). Esta respuesta la generó el orquestador local por reglas (sin IA), usando herramientas MCP reales.`,
      toolCallsExecuted: toolCallsLog
    };
  }
}
