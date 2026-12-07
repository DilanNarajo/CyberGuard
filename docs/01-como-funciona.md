# Cómo funciona CyberGuard

## La idea central

CyberGuard es un **panel de seguridad (SOC) centrado en el protocolo MCP**. Ni la interfaz web, ni el asistente de IA, ni el flujo de n8n acceden directamente a SQLite o a los archivos de log: **todos pasan por el servidor MCP**, que valida parámetros, ejecuta las reglas en código y entrega resultados con fuente verificable.

## Transporte dual: `stdio` y `HTTP`

```
Claude Desktop ──────────(stdio / JSON-RPC)──────────┐
                                                     ▼
Portal Web React (:3080) ──► Backend Express ──(HTTP /mcp :3081)──► Servidor MCP
Agente IA (Groq / otros) ────────────────────────────┤                ├─ SQLite (data/cyberguard.db)
Automatización n8n (cada 15 min) ────────────────────┘                ├─ Logs y CSV (data/logs/)
                                                                      ├─ cyber://reglas y playbooks
                                                                      └─ ip-api.com (solo IPs públicas)
```

- **Claude Desktop** lanza `mcp-server/server.js` por **`stdio`**.
- **El portal web, el agente de IA y n8n** se conectan al mismo servidor MCP por **Streamable HTTP** (`http://127.0.0.1:3081/mcp`).

## Reglas deterministas en código (no decide la IA)

La detección de ataques no depende del modelo de lenguaje. El archivo `mcp-server/rulesEngine.js` evalúa 4 reglas sobre SQLite:

| ID | Regla | Condición en código | Severidad |
|---|---|---|---|
| `R-01` | `fuerza_bruta` | `>= 6` intentos fallidos desde la misma IP en `5` min | `ALTA` |
| `R-02` | `multiples_usuarios` | `>= 5` usuarios distintos fallidos desde la misma IP en `15` min | `ALTA` |
| `R-03` | `fuera_de_horario` | Acceso exitoso o escalación `sudo` entre `20:00` y `06:59` | `MEDIA` / `ALTA` |
| `R-04` | `rutas_sensibles` | `>= 4` peticiones a `/admin`, `/.env`, `/.git`, SQLi o Traversal en `10` min | `ALTA` |

Cuando se dispara una regla, se guarda una alerta en la tabla `alerts` con una huella única (`fingerprint`) para que las ejecuciones periódicas de n8n cada 15 minutos no generen duplicados.

## Flujo de trabajo del analista

1. **Importar logs (`importar_logs`):** normaliza `.csv` o `.log` en la tabla `security_events`.
2. **Evaluar reglas (`ejecutar_reglas`):** genera alertas nuevas con su ventana de tiempo e IDs de eventos respaldo.
3. **Revisar alertas (`alertas_activas`):** filtra por severidad y muestra los eventos asociados.
4. **Agrupar en incidentes (`crear_incidente` + `actualizar_incidente`):** consolida alertas relacionadas en un incidente y registra su ciclo (`abierto` → `en análisis` → `cerrado`) con notas.
5. **Reportar (`reporte_seguridad`):** genera un documento Markdown con métricas del rango elegido y al menos una recomendación defensiva por cada tipo de incidente o alerta.

## Seguridad y defensa contra Prompt Injection

- **Datos no confiables encapsulados:** todo contenido proveniente de logs, nombres de usuario o recursos se entrega al LLM dentro de etiquetas `<datos_mcp_no_confiables>` con instrucciones explícitas de tratarlo como dato pasivo.
- **Recursos de solo lectura:** `cyber://reglas` y `cyber://playbooks/{tipo}` nunca modifican archivos.
- **Rangos RFC 5737:** todos los datos simulados usan `192.0.2.0/24`, `198.51.100.0/24` y `203.0.113.0/24`.
- **Validaciones:** Zod en todas las herramientas, SQL parametrizado, bloqueo de Path Traversal, guardia anti-acciones ofensivas y llaves API aisladas en `.env`.
