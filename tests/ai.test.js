/**
 * Pruebas del agente IA multi-proveedor con un proveedor simulado compatible con OpenAI
 * (mismo protocolo que Groq). No requiere llaves reales ni conexión a internet.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";

const requests = [];
let scenario = "tool-then-answer";
let failuresLeft = 0;

const fake = createServer(async (req, res) => {
  let body = "";
  for await (const chunk of req) body += chunk;
  const json = JSON.parse(body || "{}");
  requests.push({ url: req.url, auth: req.headers.authorization, body: json });
  const send = (status, data) => {
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify(data));
  };

  if (scenario === "unauthorized") return send(401, { error: { message: "Invalid API Key" } });
  if (failuresLeft > 0) {
    failuresLeft--;
    return send(400, { error: { message: "Invalid tool call generated", type: "invalid_request_error", failed_generation: "{bad" } });
  }

  const lastToolMsg = [...json.messages].reverse().find((m) => m.role === "tool");
  if (!lastToolMsg) {
    return send(200, {
      choices: [
        {
          message: {
            role: "assistant",
            content: null,
            tool_calls: [
              { id: "call_1", type: "function", function: { name: "consultar_ip", arguments: JSON.stringify({ ip: "203.0.113.45" }) } }
            ]
          }
        }
      ]
    });
  }
  // El resultado puede llegar truncado (límite de tokens), así que se extrae con regex y no con JSON.parse
  const ip = lastToolMsg.content.match(/"ip":\s*"([\d.]+)"/)?.[1];
  const level = lastToolMsg.content.match(/"level":\s*"(\w+)"/)?.[1];
  return send(200, {
    choices: [{ message: { role: "assistant", content: `Riesgo de ${ip}: ${level}` } }]
  });
});

let ai;
let mcpClient;

test.before(async () => {
  await new Promise((r) => fake.listen(0, "127.0.0.1", r));
  const { port } = fake.address();
  process.env.AI_PROVIDER = "custom";
  process.env.AI_BASE_URL = `http://127.0.0.1:${port}/v1`;
  process.env.AI_API_KEY = "test-key-123";
  process.env.AI_MODEL = "modelo-simulado";
  process.env.AI_FALLBACK_LOCAL = "false";
  ai = await import("../backend/aiAgent.js");
  ({ mcpClient } = await import("../backend/mcpClient.js"));
});

test.after(async () => {
  await mcpClient?.close();
  fake.close();
});

test("1. El modelo decide llamar una tool MCP real y responde con su resultado", async () => {
  scenario = "tool-then-answer";
  requests.length = 0;
  const out = await ai.runAiChat("¿Qué riesgo tiene la IP 203.0.113.45?");

  assert.equal(out.provider, "custom");
  assert.equal(out.model, "modelo-simulado");
  assert.equal(out.toolCallsExecuted.length, 1);
  assert.equal(out.toolCallsExecuted[0].tool, "consultar_ip");
  assert.equal(out.toolCallsExecuted[0].status, "OK");
  assert.match(out.reply, /203\.0\.113\.45: CRITICO/); // dato que solo sale de SQLite vía MCP

  // La llave viaja en el header Authorization, no en la URL
  assert.equal(requests[0].auth, "Bearer test-key-123");
  assert.equal(requests[0].url, "/v1/chat/completions");
  // Se envían las 8 tools con esquema limpio (sin $schema ni additionalProperties)
  assert.equal(requests[0].body.tools.length, 8);
  const raw = JSON.stringify(requests[0].body.tools);
  assert.ok(!raw.includes("$schema") && !raw.includes("additionalProperties"));
});

test("2. Reintenta una vez cuando el proveedor responde 'Invalid tool call generated' (Groq)", async () => {
  scenario = "tool-then-answer";
  failuresLeft = 1;
  requests.length = 0;
  const out = await ai.runAiChat("Investiga 203.0.113.45");
  assert.equal(out.toolCallsExecuted[0].tool, "consultar_ip");
  assert.equal(requests.length, 3); // 1 fallida + 1 con tool_call + 1 respuesta final
});

test("3. Llave inválida: error claro y sin respuesta simulada cuando AI_FALLBACK_LOCAL=false", async () => {
  scenario = "unauthorized";
  await assert.rejects(() => ai.runAiChat("hola"), /llave API inválida/);
  scenario = "tool-then-answer";
});

test("4. La configuración desde la web no acepta proveedores desconocidos ni modelos maliciosos", async () => {
  await assert.rejects(() => ai.updateAiConfig({ provider: "evil" }), /Proveedor desconocido/);
  await assert.rejects(() => ai.updateAiConfig({ model: "x; rm -rf / <script>" }), /Nombre de modelo inválido/);
  // Un proveedor sin llave en .env no se puede activar
  delete process.env.MISTRAL_API_KEY;
  await assert.rejects(() => ai.updateAiConfig({ provider: "mistral" }), /no está configurado/);

  const status = await ai.getAiStatus();
  assert.equal(status.activeProvider, "custom");
  // El estado nunca expone llaves
  assert.ok(!JSON.stringify(status).includes("test-key-123"));
});

test("5. Catálogo: Groq preconfigurado con su endpoint compatible OpenAI", () => {
  assert.equal(ai.PROVIDERS.groq.baseUrl, "https://api.groq.com/openai/v1");
  assert.equal(ai.PROVIDERS.groq.keyEnv, "GROQ_API_KEY");
  assert.equal(ai.PROVIDERS.groq.kind, "openai");
});
