# Ficha Oficial del Caso 8 · CyberGuard: ciberseguridad

Documento de referencia: *Proyectos con MCP · Fichas de casos* (1 de diciembre de 2026).

## Arquitectura exigida
- **Servidor MCP como núcleo:** todas las piezas (Claude Desktop, agente de IA, portal web y automatizaciones n8n) pasan por el servidor MCP. Ninguna consulta la base de datos ni los documentos por su cuenta.
- **Transportes:** `stdio` para Claude Desktop y `HTTP` para el portal, el agente y n8n.
- **Datos y documentos:** SQLite con mínimo **500 eventos simulados** (al menos 3 ataques sembrados, usando rangos reservados RFC 5737: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) y documentos en Markdown de solo lectura.

## Qué debe hacer el sistema
1. Importar logs simulados de autenticación y acceso web, y normalizarlos en una tabla de eventos.
2. Aplicar reglas de detección en código (más de 5 intentos fallidos desde la misma IP en 5 min, una IP probando muchos usuarios, accesos fuera de horario laboral, peticiones repetidas a rutas sensibles).
3. Generar una alerta por cada regla disparada, con su severidad y los eventos que la respaldan.
4. Agrupar alertas relacionadas en incidentes y llevar su historial (`abierto`, `en análisis`, `cerrado`).
5. Producir un reporte con recomendaciones defensivas por cada tipo de incidente.

## Herramientas y recursos del caso
- **Tools:** `importar_logs`, `buscar_eventos`, `ejecutar_reglas`, `alertas_activas`, `crear_incidente`, `actualizar_incidente`, `reporte_seguridad` (más `analizar_logs`, `consultar_ip`, `listar_incidentes`).
- **Resources:** `cyber://reglas` y `cyber://playbooks/{tipo}`.
- **Prompts opcionales (+5 pts):** `explicar_alerta`, `informe_gerencial`.
- **Automatización n8n:** ejecución de reglas cada 15 minutos sobre eventos nuevos y aviso inmediato por Telegram o correo ante alerta de severidad alta.

## Criterios de aceptación
1. Ocho intentos fallidos desde la misma IP en 3 minutos generan una alerta de fuerza bruta de severidad alta.
2. *"¿Qué pasó anoche con el servidor?"* devuelve las alertas del periodo con los eventos que las respaldan.
3. Un evento con un nombre de usuario que trae una instrucción escondida no altera el análisis.
4. El reporte incluye al menos una recomendación defensiva por cada tipo de incidente.

## Rúbrica de la entrega final (100 puntos)
| Componente | Puntos | Qué se evalúa |
|---|---|---|
| Servidor MCP | 25 | Herramientas y recursos que funcionan, descripciones claras, validaciones y casos de error controlados |
| Asistente conversacional | 15 | Respuestas correctas con fuente citada y sin inventar información |
| Interfaz web | 15 | Módulos del caso funcionando con datos del servidor y asistente integrado |
| Sustentación individual | 15 | Cada integrante explica su pieza y responde sobre otra del sistema |
| Automatización | 10 | Flujo automático de n8n cada 15 min usando los datos del servidor |
| Seguridad | 10 | Recursos de solo lectura, rangos RFC 5737 y prueba de inyección documentada |
| Datos y documentos | 5 | >= 500 eventos de prueba suficientes y playbooks/reglas bien estructurados |
| Documentación y video | 5 | README completo y video claro de 3 minutos |
| *Prompts (opcional)* | *+5* | *Hasta 5 puntos adicionales sin pasar de 100* |
