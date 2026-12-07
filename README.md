# CyberGuard — Asistente de Ciberseguridad con MCP

Proyecto desarrollado para la actividad práctica **Proyectos con MCP · Caso 8: CyberGuard (ciberseguridad)**.  
Plataforma de monitoreo defensivo sobre datos simulados RFC 5737 con servidor MCP dual (`stdio` + `HTTP`), base de datos SQLite (eventos, alertas, incidentes, reputación IP y auditoría), reglas deterministas en ventana temporal, automatización en n8n, asistente de IA con defensa contra prompt injection e interfaz web en React.

## Documentación

En la carpeta [`docs/`](docs/README.md) encuentras: ficha del caso y rúbrica, explicación técnica, guion del video de 3 minutos, guía de exposición de 15 minutos, flujo n8n y prueba documentada de seguridad.

## Arquitectura

Todas las piezas pasan por el servidor MCP; ninguna consulta la base de datos ni los archivos por su cuenta.

```
Claude Desktop ──────────(stdio / JSON-RPC)──────────┐
                                                     ▼
Portal Web React (:3080) ──► Backend Express ──(HTTP /mcp :3081)──► Servidor MCP (mcp-server/)
Agente IA (Groq / Claude / Gemini) ──────────────────┤                  ├─ SQLite (data/cyberguard.db)
Automatización n8n (cada 15 min) ────────────────────┘                  ├─ Logs y CSV (data/logs/)
                                                                        ├─ Reglas y Playbooks (cyber://)
                                                                        └─ ip-api.com (solo IPs públicas)
```

## Capacidades MCP

### Tools (10)
- `importar_logs(ruta, tipo)`: normaliza archivos `.csv` o `.log` de `data/logs/` e inserta eventos en SQLite sin duplicados.
- `buscar_eventos(ip, usuario, desde, hasta, resultado, ...)`: consulta eventos con filtros por IP, usuario, rango de fechas y resultado (`exitoso`/`fallido`).
- `ejecutar_reglas(desde, hasta)`: evalúa las 4 reglas deterministas en ventana de tiempo (`fuerza_bruta`, `multiples_usuarios`, `fuera_de_horario`, `rutas_sensibles`) y persiste alertas sin duplicarlas.
- `alertas_activas(severidad)`: lista las alertas en estado `ABIERTA` con sus eventos respaldo.
- `crear_incidente(ids_alertas, resumen, ...)`: agrupa alertas existentes en un incidente (o registra uno nuevo manualmente).
- `actualizar_incidente(id, estado, nota)`: actualiza el estado (`abierto`, `en análisis`, `cerrado` y equivalentes) y añade nota del analista.
- `reporte_seguridad(desde, hasta, titulo, incluir_logs)`: genera un reporte Markdown en el periodo con al menos una recomendación defensiva por cada tipo de incidente/alerta.
- `analizar_logs`, `consultar_ip`, `listar_incidentes`: análisis directo de logs, inteligencia IP local/OSINT y listado de incidentes.

### Resources (6, solo lectura)
- `cyber://reglas`: reglas de detección con umbral, ventana temporal, severidad y playbook.
- `cyber://playbooks/{tipo}`: pasos defensivos por tipo (`fuerza-bruta`, `fuera-de-horario`, `rutas-sensibles`, `web-owasp`, `nist`).
- `cyberguard://soc/resumen`, `cyberguard://logs/{archivo}`, `cyberguard://playbooks/{archivo}`, `cyberguard://reportes/{archivo}`.

### Prompts (4)
- `explicar_alerta`, `informe_gerencial`, `auditoria_soc_diaria`, `investigar_ip_sospechosa`.

## Instalación y uso

Requiere Node.js v22.5+ (usa `node:sqlite` integrado).

```bash
npm install
npm run seed
npm test
npm start
```

- Interfaz web: `http://localhost:3080`
- Servidor MCP HTTP (para portal, agente y n8n): `http://127.0.0.1:3081/mcp`
- Servidor MCP HTTP independiente (opcional): `npm run mcp:http`
- Servidor MCP `stdio` (para Claude Desktop / MCP Inspector): `npm run mcp`

## Automatización con n8n

El flujo importable está en [`n8n/cyberguard-alertas-15min.json`](n8n/cyberguard-alertas-15min.json) con su guía en [`n8n/README.md`](n8n/README.md). Se ejecuta cada 15 minutos, llama por HTTP al servidor MCP (`ejecutar_reglas` y `alertas_activas`) y envía aviso inmediato por Telegram o correo cuando aparece una alerta de severidad alta.

## Proveedor de IA

Compatible con Groq (configurado por defecto en `.env`), OpenAI, Gemini, Claude, OpenRouter, DeepSeek, Mistral, Ollama y LM Studio. Las llaves se leen exclusivamente desde `.env` en el servidor y nunca se exponen en el frontend.

## Integración con Claude Desktop

Copia el bloque de `claude_desktop_config.example.json` en `%APPDATA%\Claude\claude_desktop_config.json` y reinicia Claude Desktop.
