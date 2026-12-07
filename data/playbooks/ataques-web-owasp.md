# Playbook Defensivo: Detección y Mitigación de Ataques Web (OWASP Top 10)

**ID:** PB-SEC-002  
**MITRE ATT&CK:** T1190 (Exploit Public-Facing Application)  
**Severidad objetivo:** CRÍTICA / ALTA  

## 1. Patrones Detectados en Logs HTTP
- **Inyección SQL (SQLi):** cadenas como `' OR 1=1`, `UNION SELECT`, `--`, `SLEEP(`, user-agent `sqlmap`.
- **Path Traversal / LFI:** secuencias `../`, `%2e%2e/`, intentos de lectura de `/etc/passwd`, `/etc/shadow`, `.env`, `.git/config`.
- **Cross-Site Scripting (XSS):** payloads con `<script>`, `onerror=`, `javascript:`.
- **Escaneo automatizado:** ráfagas de respuestas `404` hacia rutas sensibles (`/wp-admin`, `/phpmyadmin`, `/backup.sql`) con herramientas como `Nikto`.

## 2. Respuesta Defensiva
1. Validar códigos de respuesta HTTP: confirmar que las peticiones maliciosas fueron rechazadas (`400` / `403` / `404`) y no devolvieron `200 OK`.
2. Activar reglas estrictas de **WAF (Web Application Firewall)** con bloqueo por firma y *rate-limiting* por IP.
3. Revisar logs de base de datos y aplicación en la misma ventana de tiempo.

## 3. Remediación en Código
- Utilizar exclusivamente **consultas SQL parametrizadas (Prepared Statements)** u ORM seguro.
- Aplicar listas blancas estrictas y normalización de rutas (`path.basename` + verificación de prefijo) para prevenir *Path Traversal*.
- Implementar Content-Security-Policy (CSP) y sanitización de salidas HTML para mitigar XSS.
- Nunca exponer archivos `.env`, `.git` ni respaldos `.sql` en directorios públicos del servidor web.
