# Parte 1 · Cómo funciona CyberGuard

## La idea en una frase

CyberGuard es un **centro de monitoreo de seguridad (SOC) con un asistente de IA**. La IA no inventa respuestas: para contestar tiene que **pedirle a un servidor MCP que ejecute herramientas reales** sobre logs, una base de datos y una API externa.

## Una analogía para entenderlo (y para el video)

Piensa en un hospital:
- **La IA (Groq)** es el médico: entiende lo que le preguntas y decide qué examen pedir, pero no toca el laboratorio.
- **El servidor MCP** es el laboratorio: tiene los equipos (las herramientas) y es el único que accede a las muestras (los datos).
- **El cliente MCP** es la enfermera que lleva la orden del médico al laboratorio y le trae el resultado.
- **El protocolo MCP** es el formulario estándar de órdenes: cualquier médico, sea Groq, Claude o Gemini, sabe llenarlo.

## Las piezas del sistema

```
 ┌────────────────────────────┐
 │ 1. Interfaz web (frontend) │  Lo que ves en el navegador: módulos, gráficas, chat
 └─────────────┬──────────────┘
               │ HTTP (API REST)
 ┌─────────────▼──────────────┐
 │ 2. Backend Express (3080)  │  Recibe las peticiones de la web
 │   ├─ Agente IA ────────────┼──► 3. Groq (modelo gpt-oss-120b, en internet)
 │   └─ Cliente MCP           │
 └─────────────┬──────────────┘
               │ MCP = JSON-RPC 2.0 por stdio (proceso hijo, sin red)
 ┌─────────────▼──────────────┐
 │ 4. Servidor MCP            │  8 Tools · 4 Resources · 2 Prompts
 └──┬──────────┬──────────┬───┘
    ▼          ▼          ▼
 SQLite     Archivos    ip-api.com
 (eventos,  (.log y     (geolocalización
 incidentes, playbooks   de IPs públicas)
 auditoría)  .md)
```

| Pieza | Qué es | Responsabilidad |
|---|---|---|
| **Frontend** | HTML, CSS y JavaScript con Chart.js | Mostrar datos, formularios, gráficas y el chat |
| **Backend** | Node.js con Express | Recibir peticiones, coordinar la IA y el cliente MCP |
| **Agente IA** | `backend/aiAgent.js` | Conversar con Groq y ejecutar las herramientas que el modelo pide |
| **Cliente MCP** | `backend/mcpClient.js` | Hablar con el servidor MCP y registrar cada llamada (trazas) |
| **Servidor MCP** | `mcp-server/server.js` | Exponer herramientas y recursos, validar todo y tocar los datos |
| **SQLite** | `data/cyberguard.db` | Eventos de seguridad, incidentes, reputación de IPs y auditoría |
| **Archivos** | `data/logs`, `data/playbooks`, `data/reports` | Logs (SSH, web, firewall), guías de respuesta y reportes |
| **ip-api.com** | API pública externa | Ubicación, ISP y proveedor de una IP pública |

## Los 3 conceptos MCP que debes dominar

- **Tool (herramienta):** una **acción** que se ejecuta, por ejemplo "analizar un log" o "registrar un incidente". Tiene nombre, descripción y parámetros validados.
- **Resource (recurso):** **contenido para leer**, identificado por una dirección como `cyberguard://logs/auth.log`. No ejecuta nada, solo entrega información.
- **Prompt:** una **plantilla de tarea** reutilizable, por ejemplo "auditoría diaria del SOC".

**Las 8 tools:**

| Tool | Qué hace |
|---|---|
| `analizar_logs` | Lee un log y detecta fuerza bruta SSH, password spraying, intentos de sudo, inyección SQL, XSS, path traversal, escáneres y escaneo de puertos |
| `consultar_eventos` | Busca eventos en SQLite con filtros de severidad, tipo, IP y palabra clave |
| `detectar_patrones_sospechosos` | Cruza la base de datos con todos los logs y encuentra IPs reincidentes |
| `consultar_ip` | Calcula el riesgo de una IP con datos locales y, si es pública, consulta ip-api.com |
| `listar_incidentes` | Lista incidentes por estado y severidad |
| `registrar_incidente` | Crea un incidente nuevo y deja constancia en la auditoría |
| `actualizar_estado_incidente` | Cambia el estado (ABIERTO → EN_INVESTIGACION → CONTENIDO → RESUELTO) y agrega notas |
| `generar_reporte_seguridad` | Crea un reporte ejecutivo en Markdown y lo publica como Resource |

**Los 4 resources:** el resumen del SOC (`cyberguard://soc/resumen`), los logs, los playbooks y los reportes.

**Los 2 prompts:** `auditoria_soc_diaria` e `investigar_ip_sospechosa`.

## Qué pasa cuando le preguntas algo al asistente

Ejemplo: escribes *"Investiga la IP 203.0.113.45"*.

1. **El navegador** envía la pregunta al backend.
2. **El backend** le pide al servidor MCP la lista de herramientas (`tools/list`). Recibe las 8, cada una con su descripción y sus parámetros.
3. **El backend** envía a Groq tu pregunta junto con esa lista.
4. **Groq decide** que necesita `consultar_ip` con `{ ip: "203.0.113.45" }` y lo responde en formato estructurado. Todavía no ha contestado nada.
5. **El cliente MCP** envía esa orden al servidor (`tools/call`).
6. **El servidor MCP valida** que la IP sea válida, consulta SQLite (reputación, eventos, incidentes), calcula el riesgo y registra la operación en la auditoría.
7. **El resultado real** vuelve a Groq, que redacta la respuesta en español: riesgo CRÍTICO 92/100, 5 eventos, recomendaciones.
8. **La interfaz** muestra la respuesta, la etiqueta con la herramienta usada (`consultar_ip · OK`) y el proveedor (Groq). Además, todo queda en **Actividad MCP**.

**El punto clave para el profesor:** quien decide qué herramienta usar es el modelo, y quien ejecuta y valida es el servidor MCP. La IA nunca toca la base de datos directamente.

## Dos formas de usar las mismas herramientas

- **Con botones** (Resumen, Logs, Incidentes, etc.): la web llama directo a las tools MCP, sin IA.
- **Con lenguaje natural** (Asistente): la IA elige qué tools llamar.

Las dos pasan por el **mismo servidor MCP**. En Actividad MCP se distinguen por la columna *Origen*: `DASHBOARD` o `USER_ACTION` para los botones, `AI_AGENT` para la IA.

## Seguridad (lo que hay que mencionar)

- **Validación de parámetros:** las IPs deben ser IPv4 válidas, los estados vienen de una lista cerrada y los textos tienen límite de largo.
- **Consultas SQL parametrizadas:** una inyección SQL no funciona.
- **Protección contra path traversal:** no se puede leer nada fuera de las carpetas permitidas, por ejemplo `../../.env`.
- **Filtro defensivo:** rechaza pedidos ofensivos como "metasploit" o "reverse shell".
- **Auditoría:** cada operación queda en la tabla `audit_log`.
- **Llave de IA protegida:** solo vive en el `.env` del servidor y no se puede cambiar desde la web. El backend solo escucha en `localhost`.
- **Datos simulados:** las IPs son de rangos de documentación (RFC 5737) y no se ejecuta nada ofensivo.

---

# Parte 2 · Qué puedes hacer con la plataforma

1. Ver el estado de seguridad de un vistazo: eventos, alertas críticas, incidentes abiertos e IPs sospechosas.
2. Leer y analizar logs de SSH, servidor web y firewall, y detectar ataques con su técnica MITRE ATT&CK.
3. Pegar líneas de log propias y analizarlas al instante.
4. Correlacionar la base de datos con los logs para encontrar las IPs más peligrosas.
5. Investigar cualquier IP: riesgo, historial e incidentes; si es pública, también país, ISP y si es VPN o hosting.
6. Registrar incidentes y gestionar su ciclo de vida con notas del analista.
7. Consultar playbooks (guías de respuesta) y generar y descargar reportes ejecutivos.
8. Hacer todo lo anterior hablándole al asistente en español.
9. Auditar en Actividad MCP cada llamada real entre cliente y servidor.
10. Cambiar de proveedor de IA (Groq, Gemini, Claude, OpenAI, Ollama...) sin tocar el código.

---

# Parte 3 · Qué hace cada módulo

El menú lateral tiene **Monitoreo** (Resumen, Logs, Incidentes, Consulta IP), **Herramientas** (Documentos, Asistente) y **Sistema** (Actividad MCP).

### 1. Resumen (dashboard)
- **4 tarjetas:** eventos registrados, alertas críticas, incidentes abiertos e IPs sospechosas.
- **Gráfica de dona:** eventos por severidad (crítica, alta, media, baja).
- **Gráfica de barras:** tipos de eventos (fallos de autenticación, password spraying, inyección SQL...).
- **Eventos recientes:** tabla con filtro por severidad. Si haces clic en una IP, te lleva a investigarla.
- **Botón "Detectar patrones":** ejecuta la correlación y muestra IPs reincidentes, hallazgos en logs y recomendaciones.
- **IPs con más actividad:** ranking con etiqueta de riesgo.
- **Por detrás:** el resource `cyberguard://soc/resumen` y las tools `listar_incidentes`, `consultar_eventos` y `detectar_patrones_sospechosos`.

### 2. Logs
- **Selector de archivo:** `auth.log` (SSH), `web-access.log` (servidor web) y `firewall.log`.
- **"Cargar archivo":** muestra el contenido crudo. Es la lectura de un **Resource**.
- **"Analizar log":** ejecuta la **Tool** `analizar_logs` y muestra los hallazgos con severidad, IP, técnica MITRE, resumen, recomendación y líneas de evidencia.
- **Caja de texto:** pegas tus propias líneas y pulsas "Analizar texto".
- Este módulo es ideal para explicar la **diferencia entre Resource y Tool**: el mismo archivo se puede leer o se puede analizar.

### 3. Incidentes
- Filtros por estado y por severidad.
- Cada tarjeta muestra código (INC-2026-00X), severidad, estado, técnica MITRE, descripción y recomendación.
- En cada incidente puedes **cambiar el estado y agregar notas**, con la tool `actualizar_estado_incidente`.
- El botón **"Nuevo incidente"** abre un formulario validado y usa la tool `registrar_incidente`.

### 4. Consulta IP
- Una caja para escribir la IP y accesos rápidos: `203.0.113.45`, `192.0.2.88`, `185.220.101.45`, `10.0.1.44` y `8.8.8.8`.
- Muestra el nivel de riesgo (0-100), el tipo de red (privada, laboratorio o pública), la clasificación local, los eventos e incidentes y una recomendación.
- **Con `8.8.8.8` se ve la API externa real:** como es una IP pública, consulta ip-api.com y trae país, ciudad, ISP y ASN. Es la prueba de la **fuente externa**.
- Usa la tool `consultar_ip`.

### 5. Documentos
- **Lista de recursos:** los playbooks (fuerza bruta SSH, ataques web OWASP, respuesta a incidentes NIST) y los reportes generados.
- Al hacer clic se muestra el documento formateado, con un botón **"Descargar .md"**.
- **"Generar reporte"** usa la tool `generar_reporte_seguridad`. El reporte nuevo aparece en la lista como un Resource más.

### 6. Asistente
- Indica el proveedor activo: **Groq (openai/gpt-oss-120b) · 8 herramientas MCP**.
- **Botones de ejemplo:** "Analizar auth.log", "Detectar patrones", "Consultar IP", "Revisar web-access.log", "Generar reporte" y "Registrar incidente".
- Debajo de cada respuesta aparece **qué herramientas MCP usó el modelo**, con tiempo y estado (por ejemplo, `analizar_logs (21ms · OK)`), y la etiqueta del proveedor.
- Si el proveedor falla, una franja amarilla avisa que respondió el modo de respaldo.

### 7. Actividad MCP (el inspector)
- **Herramientas MCP:** las 8 tools con su descripción y parámetros, tal como el servidor se las anuncia al cliente.
- **Recursos y Prompts:** lo que el servidor expone.
- **Registro de llamadas:** cada mensaje cliente → servidor con hora, origen (`AI_AGENT`, `USER_ACTION`, `DASHBOARD`), método (`tools/call`, `resources/read`, `tools/list`), herramienta o URI, tiempo, estado y detalle.
- Es **la evidencia** de que el sistema no simula: cada respuesta tiene llamadas MCP reales detrás.

### Barra superior
- **Estado:** "alerta elevada" si hay incidentes abiertos o alertas críticas.
- **Modelo:** el proveedor y modelo activos. Al pulsarlo, se puede cambiar de proveedor, pero nunca la llave.
- **Actualizar:** recarga los datos.

---

## La interfaz web

La interfaz está hecha en React + TypeScript + Tailwind CSS (carpeta `web/`). Tiene un fondo animado WebGL,
tarjetas KPI con mini gráficos de tendencia y gráficos Recharts. Cada panel lleva una etiqueta morada que dice
de qué *tool* o *resource* MCP vienen sus datos, así se ve que todo pasa por el protocolo.
