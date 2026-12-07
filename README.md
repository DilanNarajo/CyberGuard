# CyberGuard — Asistente de Ciberseguridad con MCP

Proyecto desarrollado para la actividad práctica de **Model Context Protocol (MCP) — Reto 8**.  
Plataforma de monitoreo defensivo sobre datos simulados que integra un servidor MCP propio, base de datos SQLite, análisis de logs, consulta de direcciones IP, asistente de IA e interfaz web.

## Documentación

En la carpeta [`docs/`](docs/README.md): cómo funciona, guion del video, guía de exposición y cómo colaborar.

## Arquitectura

```
Interfaz Web React (web/ → web/dist)
        |
        v  HTTP REST
Backend Express (backend/index.js)
        |
        v
Agente IA + Cliente MCP (backend/aiAgent.js + backend/mcpClient.js)
        |
        v  JSON-RPC 2.0 (stdio)
Servidor MCP (mcp-server/server.js)
        |
        +--> SQLite (data/cyberguard.db)
        +--> Logs (data/logs/*.log)
        +--> Playbooks y Reportes (data/playbooks/*.md, data/reports/*.md)
        +--> API ip-api.com (consulta pública de IPs enrutables)
```

## Capacidades MCP

### Tools (8)
- `analizar_logs`: analiza archivos `.log` o texto ingresado para detectar fuerza bruta SSH, password spraying, escalación `sudo`, SQLi, Path Traversal, XSS, escáneres web y escaneos de puertos.
- `consultar_eventos`: consulta la tabla `security_events` en SQLite con filtros parametrizados.
- `detectar_patrones_sospechosos`: correlaciona eventos de SQLite con los archivos de log.
- `consultar_ip`: valida IPv4, consulta actividad local y enriquece IPs públicas con `ip-api.com`.
- `listar_incidentes`: consulta incidentes registrados por estado y severidad.
- `registrar_incidente`: guarda un nuevo incidente validado y deja registro en `audit_log`.
- `actualizar_estado_incidente`: actualiza estado (`ABIERTO`, `EN_INVESTIGACION`, `CONTENIDO`, `RESUELTO`, `FALSO_POSITIVO`) y notas.
- `generar_reporte_seguridad`: crea un reporte en Markdown dentro de `data/reports/` accesible como recurso MCP.

### Resources (4)
- `cyberguard://soc/resumen`
- `cyberguard://logs/{archivo}`
- `cyberguard://playbooks/{archivo}`
- `cyberguard://reportes/{archivo}`

### Prompts (2)
- `auditoria_soc_diaria`
- `investigar_ip_sospechosa`

## Instalación y uso

Requiere Node.js v22.5+ (usa `node:sqlite` integrado).

```bash
npm install
npm run seed
npm test
npm start
```

Abrir en el navegador: `http://localhost:3080`

`npm install` compila automáticamente la interfaz (`postinstall` → `vite build web`). Si cambias algo en `web/`, vuelve a compilar con `npm run build`.

## Interfaz web (React)

Carpeta `web/`: React 18 + TypeScript + Vite + Tailwind CSS 4, con estructura tipo shadcn/ui
(`web/src/components/ui`, alias `@/`).

- `components/ui/shader-background.tsx`: fondo animado WebGL (respeta "reducir movimiento").
- `components/ui/revenue-charts-kpi.tsx`: tarjetas KPI y gráficos (Recharts) del Resumen.
- `views/`: los 7 módulos (Resumen, Logs, Incidentes, Consulta IP, Documentos, Asistente IA, Actividad MCP).
- `lib/api.ts`: cliente de la API y tipos de los datos MCP.

Desarrollo con recarga en caliente (dos terminales):

```bash
npm start          # backend + servidor MCP en :3080
npm run dev:web    # interfaz en http://localhost:5173 (reenvía /api al :3080)
```

## Proveedor de IA (cualquier API)

El asistente funciona con cualquier proveedor. Los que exponen la API *Chat Completions* compatible con OpenAI (Groq, OpenAI, Gemini, OpenRouter, DeepSeek, Mistral, Ollama, LM Studio o uno propio con `AI_PROVIDER=custom`) comparten un mismo adaptador genérico. Claude usa la API nativa de Anthropic.

1. Copiar `.env.example` como `.env`.
2. Elegir el proveedor y poner **solo** su llave. Ejemplo con Groq:
   ```
   AI_PROVIDER=groq
   GROQ_API_KEY=gsk_...
   ```
3. `npm start`. La consola muestra el proveedor y el modelo activos.

Desde la interfaz (botón **Modelo**) se puede cambiar el proveedor o el modelo en caliente, pero **no** las llaves ni las URL: por seguridad, esas solo se leen del `.env`. Así nadie puede redirigir la llave a un servidor ajeno.

Con `AI_FALLBACK_LOCAL=false` el sistema muestra el error del proveedor en lugar de responder con el orquestador local por reglas. Es útil en la sustentación para demostrar que quien decide qué herramienta MCP usar es el modelo real.

## Seguridad del backend

- Escucha solo en `127.0.0.1`: la API no tiene login, así que no queda expuesta a la red.
- Sin CORS abierto: otros sitios web no pueden llamar la API desde el navegador.
- `POST /api/ai/config` acepta únicamente `provider` (de una lista cerrada) y `model` (validado con una expresión regular).

## Integración con Claude Desktop

Copiar el bloque de `claude_desktop_config.example.json` en `%APPDATA%\Claude\claude_desktop_config.json`, reemplazar `C:/RUTA/AL/PROYECTO` por la ruta real y reiniciar Claude Desktop.
