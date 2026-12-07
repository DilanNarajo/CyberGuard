# Automatización n8n — CyberGuard (Caso 8)

Flujo programado en [cyberguard-alertas-15min.json](cyberguard-alertas-15min.json) que cumple el requisito de automatización:

1. **Disparador cada 15 minutos (`Schedule Trigger`):** ejecuta automáticamente las reglas de detección sobre los eventos nuevos en SQLite.
2. **Llamada MCP por HTTP (`POST http://127.0.0.1:3081/mcp`):**
   - Primero invoca `tools/call` → `ejecutar_reglas`.
   - Luego consulta `tools/call` → `alertas_activas` (`severidad: "ALTA"`).
3. **Filtro (`Evaluar alertas altas` + `IF`):** verifica si existen alertas de severidad `ALTA` o `CRITICA` y arma el mensaje con código de alerta, regla, IP origen y resumen.
4. **Notificación inmediata:** envía aviso por **Telegram** (o **Correo SMTP**, nodo alternativo listo para activar).

## Cómo importarlo y probarlo en n8n

1. Inicia CyberGuard (`npm start`) o solo el servidor MCP HTTP (`npm run mcp:http`), que escucha en `http://127.0.0.1:3081/mcp`.
2. Abre n8n → **Workflows → Import from File** y selecciona `n8n/cyberguard-alertas-15min.json`.
3. Si n8n corre dentro de Docker, cambia la URL `127.0.0.1:3081` en los dos nodos HTTP por `http://host.docker.internal:3081/mcp`.
4. Configura tu credencial de Telegram (Bot Token + Chat ID) o habilita el nodo de correo SMTP.
5. Pulsa **Execute Workflow** para probar la ejecución manual inmediata, o activa el flujo para que corra solo cada 15 minutos.

> Nota: Si prefieres usar el nodo nativo **MCP Client** de n8n, apúntalo al mismo endpoint Streamable HTTP `http://127.0.0.1:3081/mcp` y selecciona la herramienta `ejecutar_reglas`.
