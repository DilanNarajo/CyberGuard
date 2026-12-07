# Guía rápida: cómo usar CyberGuard y cómo exponerlo

## 1. Antes de entrar (5 minutos)

1. **Arrancar el servidor:**
   ```powershell
   cd cyberguard-mcp; npm start
   ```
   Confirma que la consola diga `Proveedor IA activo: Groq (openai/gpt-oss-120b)` y `Cliente MCP conectado (8 tools...)`.
2. Abre **http://localhost:3080**.
3. **Prueba que Groq responde:** en **Asistente**, escribe "Investiga la IP 203.0.113.45".
   - Si la respuesta trae una franja amarilla de advertencia, Groq falló y respondió el modo local. Revisa la llave en el `.env`.
4. Deja abiertas, en pestañas o ventanas: la app, la consola del servidor y el README con el diagrama.
5. Opcional: corre `npm test` antes de empezar para mostrar los 12 tests en verde.

## 2. Guion de la exposición (unos 12 minutos, repartido entre 3)

### Integrante 1: problema, arquitectura y MCP (4 min)

**Problema:** las pymes y las universidades no tienen un SOC (centro de operaciones de seguridad). Sus logs se acumulan sin que nadie los revise. CyberGuard es un analista de seguridad asistido por IA que lee logs, correlaciona eventos y propone acciones **defensivas**, siempre sobre datos simulados.

**Arquitectura** (dibújala o muéstrala):

```
Navegador (frontend HTML/JS + Chart.js)
   │ HTTP REST
Backend Express (puerto 3080)
   ├─ Agente IA ──► Groq (modelo gpt-oss-120b)
   └─ Cliente MCP
        │ JSON-RPC 2.0 por stdio
     Servidor MCP (mcp-server/server.js)
        ├─ 8 Tools     → SQLite (eventos, incidentes, reputación IP, auditoría)
        ├─ 4 Resources → logs .log, playbooks .md, reportes .md, resumen SOC
        ├─ 2 Prompts   → auditoría diaria, investigar IP
        └─ API externa → ip-api.com (geolocalización de IPs públicas)
```

**La frase clave:** "La IA no tiene acceso directo a la base de datos. Solo puede pedir al servidor MCP que ejecute una herramienta, y el servidor valida todo antes de ejecutarla."

**Flujo de una pregunta, en 4 pasos:**
1. El backend le pide al servidor MCP la lista de herramientas (`tools/list`), cada una con su esquema JSON.
2. Le envía a Groq la pregunta junto con esa lista.
3. Groq responde: "llama `consultar_ip` con `{ip: ...}`". El backend la ejecuta vía MCP (`tools/call`) y le devuelve el resultado real.
4. Groq redacta la respuesta final con esos datos.

### Integrante 2: demostración en vivo (5 min)

Un recorrido rápido por la interfaz: **Resumen** (indicadores y gráficas) → **Logs** → **Incidentes** → **Consulta IP** → **Documentos**.

Luego, en **Asistente**, estas preguntas en orden:

| Pregunta | Herramienta MCP que se dispara | Qué mostrar |
|---|---|---|
| "Haz un diagnóstico del SOC y dime las IPs más peligrosas" | `detectar_patrones_sospechosos` | Correlación entre la BD y los logs |
| "Investiga la IP 203.0.113.45" | `consultar_ip` | Riesgo CRÍTICO, eventos e incidentes |
| "Analiza el archivo web-access.log" | `analizar_logs` | SQLi, path traversal, escáner Nikto |
| "Registra un incidente crítico por fuerza bruta SSH desde 203.0.113.45" | `registrar_incidente` | Ir a **Incidentes**: aparece el nuevo |
| "Genera un reporte ejecutivo" | `generar_reporte_seguridad` | Ir a **Documentos**: el reporte quedó como Resource |

**El momento clave:** abre **Actividad MCP**. Ahí se ve cada llamada real: quién la hizo (`AI_AGENT`), qué herramienta, con qué argumentos y cuánto tardó. Eso prueba que no es "una conversación que simula", que es justo lo que el profesor dijo que no aceptaría.

### Integrante 3: seguridad, pruebas y conclusiones (3 min)

**Demo de seguridad en vivo:**
- En el chat: *"Analiza el archivo ../../.env"*. El servidor lo bloquea con "Path Traversal detectado". La IA no puede salirse de la carpeta de logs.
- En **Consulta IP**, escribe `1.1.1.1' OR '1'='1`. La IP se rechaza como inválida, porque se valida y las consultas SQL son parametrizadas.

**Controles que hay que mencionar:**
- Validación de parámetros con zod.
- Consultas SQL parametrizadas.
- Lista blanca de archivos y extensiones.
- Tabla `audit_log` con cada operación.
- Las llaves API solo viven en el `.env`, nunca en el navegador.
- El backend escucha solo en localhost.
- Filtro de solicitudes ofensivas.

**Pruebas:** muestra `npm test` con 12 tests. Hay 7 del servidor MCP y 5 del agente IA, estos últimos con un proveedor simulado, sin gastar llave.

**Conclusiones:**
- **Aprendizaje:** MCP desacopla la IA de los datos. Cambiar de Groq a Claude o a Gemini es cambiar una línea del `.env`.
- **Limitaciones:** los datos son simulados, no hay login ni roles y el plan gratuito de Groq tiene límites de uso.
- **Mejoras futuras:** autenticación, fuentes reales de amenazas (abuse.ch, AbuseIPDB), aprobación humana antes de crear incidentes y despliegue con Docker.

## 3. Preguntas probables del profesor

- **¿Qué es MCP?** Un protocolo estándar (JSON-RPC 2.0) para que un modelo de IA use herramientas y datos externos. El servidor expone capacidades y el cliente las descubre y las invoca.
- **¿Tool, Resource y Prompt?** La Tool *ejecuta* una acción, por ejemplo consultar o registrar. El Resource *expone* contenido para leer: logs, playbooks, reportes. El Prompt es una plantilla de tarea reutilizable.
- **¿Por qué stdio?** El servidor corre como proceso hijo del backend, en la misma máquina, sin abrir puertos de red. Es el transporte estándar para servidores locales.
- **¿Cómo sabe el modelo qué herramientas hay?** Por `tools/list`. Cada tool trae nombre, descripción y un esquema JSON generado desde zod.
- **¿Y si la IA inventa una herramienta o mete parámetros maliciosos?** El backend solo ejecuta nombres que existen en el servidor. Además, el servidor valida cada parámetro (zod, IPv4, nombres de archivo) antes de tocar la base de datos.
- **¿Por qué Groq?** Es rápido, tiene plan gratuito y usa la API compatible con OpenAI. El sistema soporta además OpenAI, Gemini, Claude, Ollama y otros.
- **¿Dónde está la llave?** Solo en el `.env` del servidor, que no se sube al repositorio. Desde la web solo se elige proveedor y modelo. Si alguien intenta mandar una URL o una llave por la API, se ignora.
- **¿ip-api es una fuente autorizada?** Es una API pública de geolocalización y solo se consulta para IPs públicas. Las IPs del laboratorio son de rangos de documentación (RFC 5737).
- **¿Se puede usar desde Claude Desktop?** Sí. Se registra `mcp-server/server.js` en `claude_desktop_config.json`, y es el mismo servidor sin cambios.

## 4. Si algo falla en vivo

- **Franja amarilla de "orquestador local":** Groq falló o llegaste al límite. Dilo con honestidad: "el proveedor dio error y el sistema pasó a su modo de respaldo, que igual usa herramientas MCP reales". Luego espera unos segundos y repite.
- **Error 429 (límite de uso):** en el botón **Modelo**, cambia a `openai/gpt-oss-20b` y repite la pregunta.
- **Si preguntan por la columna "Severidad máx: MEDIA" de la IP 192.0.2.88:** es un bug conocido. SQL compara el texto en orden alfabético. Ya está identificado y se corrige con un `CASE`. Reconocerlo suma puntos de dominio técnico.

**Importante:** cada integrante debe poder explicar el flujo de los 4 pasos y la diferencia entre Tool y Resource. Eso es lo que más evalúan en el 5 % de dominio técnico y en la parte de arquitectura (30 %).

Si quieres, la convierto en una página para compartir con tu equipo o proyectar.