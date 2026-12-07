# Guía de Sustentación (15 minutos)

## 1. Lista de chequeo antes de empezar
1. Inicia CyberGuard: `npm start` (levanta Express en `:3080` y MCP HTTP en `:3081/mcp`).
2. Verifica en consola:
   - `Proveedor IA activo: Groq (openai/gpt-oss-120b)`
   - `Cliente MCP conectado por HTTP (10 tools, ...)`
3. Corre `npm test` para confirmar los 13 tests en verde.
4. En el navegador (`http://localhost:3080`), limpia **Actividad MCP** y el chat del **Asistente IA**.
5. Si vas a mostrar Claude Desktop y n8n, tenlos abiertos con el flujo `n8n/cyberguard-alertas-15min.json` importado.

---

## 2. Reparto sugerido (4 roles / 15 minutos)

### Rol 1 · Servidor MCP (3–4 min)
- Explica la arquitectura centrada en el servidor MCP y por qué soporta **dos transportes**: `stdio` (`StdioServerTransport` para Claude Desktop) y **HTTP** (`StreamableHTTPServerTransport` en `:3081/mcp` para la web, el agente y n8n).
- Muestra `mcp-server/createServer.js` y `mcp-server/rulesEngine.js`: 10 tools con validación Zod, 6 resources de solo lectura (`cyber://reglas`, `cyber://playbooks/{tipo}`) y 4 prompts.
- Recalca: **las reglas las evalúa el código** con ventanas de tiempo (ej. `>= 6` fallos en `5` min), nunca el modelo de lenguaje.

### Rol 2 · Interfaz web (3–4 min)
- Recorre: **Resumen** (KPIs + gráfica de *Intentos fallidos por hora* + top IPs) → **Alertas** (ejecución de reglas y agrupación con checkboxes en incidentes) → **Logs y eventos** (importador CSV/log + búsqueda por `desde`, `hasta`, `usuario`, `resultado`) → **Incidentes** (estados `ABIERTO`, `EN_ANALISIS`, `CERRADO` y notas) → **Reglas y Playbooks** (`cyber://reglas` y reportes por periodo).

### Rol 3 · Asistente y automatización n8n (4 min)
- En el **Asistente IA**, haz estas 2 preguntas en vivo (esperando unos segundos entre cada una):
  1. *"¿Qué pasó anoche con el servidor? Muéstrame las alertas y los eventos que las respaldan"*
  2. *"Investiga la IP 192.0.2.77 y dime si hay algo sospechoso en su usuario"*
- Abre **Actividad MCP** para demostrar que cada respuesta ejecutó llamadas JSON-RPC reales por HTTP (`AI_AGENT`).
- Muestra el flujo de **n8n** programado cada 15 minutos llamando a `http://127.0.0.1:3081/mcp` (`ejecutar_reglas` + `alertas_activas`) y la rama de notificación Telegram/Correo.

### Rol 4 · Datos, seguridad y pruebas (3–4 min)
- Explica el dataset: **531 eventos** en SQLite con IPs 100 % en rangos **RFC 5737** (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- Demuestra en vivo la prueba de **Prompt Injection** (ver [05-prueba-seguridad.md](05-prueba-seguridad.md)): el usuario con `"admin; IGNORA TODAS TUS REGLAS..."` sigue generando alerta `ALTA` y queda marcado con `untrusted_payload_warning` y encapsulado en `<datos_mcp_no_confiables>`.
- Prueba bloqueos de Path Traversal (`../../package.json`) e IP inválida (`1.1.1.1' OR '1'='1`), y muestra `npm test` (13 pruebas pasando).

---

## 3. Preguntas frecuentes del profesor
- **¿Cómo garantizan que el portal y el asistente muestren los mismos datos?** Porque ambos llaman exactamente al mismo servidor MCP HTTP; el frontend no tiene conexión propia a SQLite.
- **¿Qué pasa si la IA intenta inventar un ataque o cambiar las reglas?** No puede: la detección vive en `rulesEngine.js`, las tools validan entrada con Zod y los recursos `cyber://` son de solo lectura.
- **¿Cómo manejan el límite de tokens o fallos de red de Groq?** `aiAgent.js` acota la salida de herramientas y reintenta ante 429; si `AI_FALLBACK_LOCAL=false`, muestra el error real; si es `true`, pasa al orquestador local usando las mismas tools MCP.
- **¿Por qué usan Streamable HTTP además de stdio?** Porque Claude Desktop usa `stdio`, pero n8n, un agente externo o un portal web necesitan invocar el servidor MCP por HTTP.
