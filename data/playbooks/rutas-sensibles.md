# Playbook Defensivo: Peticiones Repetidas a Rutas Sensibles

**ID:** PB-SEC-005  
**MITRE ATT&CK:** T1595.003 (Wordlist Scanning) / T1190 (Exploit Public-Facing Application)  
**Severidad objetivo:** ALTA  

## 1. Indicadores de Alerta
- Cuatro o más peticiones en 10 minutos desde la misma IP hacia rutas administrativas o de configuración (`/admin`, `/.env`, `/.git`, `/wp-admin`, `/phpmyadmin`, `/backup`, `/etc/passwd`, `/etc/shadow`).
- Códigos HTTP `403` o `404` repetitivos asociados a herramientas automatizadas (`Nikto`, `sqlmap`, `curl`).

## 2. Contención y Verificación
1. Comprobar en los logs web que ninguna ruta sensible devolvió HTTP `200 OK`.
2. Bloquear temporalmente la IP de origen en WAF o firewall perimetral.
3. Validar que no existan archivos `.env`, `.git` ni respaldos `.sql` accesibles en el directorio público del servidor web.

## 3. Endurecimiento Preventivo
- Configurar reglas de rate-limiting y bloqueo automático ante escáneres en Nginx/WAF.
- Restringir `/admin` y paneles internos a red corporativa o VPN con MFA.
- Mantener monitoreo continuo mediante las reglas programadas de CyberGuard MCP.
