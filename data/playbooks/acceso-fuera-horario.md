# Playbook Defensivo: Accesos Fuera de Horario Laboral y Escalación

**ID:** PB-SEC-004  
**MITRE ATT&CK:** T1078 (Valid Accounts) / T1548.003 (Sudo and Sudo Caching)  
**Severidad objetivo:** MEDIA / CRÍTICA  

## 1. Criterios de Detección
- Inicio de sesión exitoso entre las `20:00` y las `06:59` (hora local `-05:00`) fuera de ventanas de mantenimiento autorizadas.
- Intentos no autorizados de `sudo` o lectura de archivos críticos (`/etc/shadow`, `/etc/sudoers`) durante horario nocturno.

## 2. Respuesta Defensiva Inmediata
1. Confirmar con el titular de la cuenta si el acceso nocturno corresponde a una actividad autorizada.
2. Si el acceso no fue autorizado, **revocar sesiones activas** y rotar contraseñas o llaves SSH de la cuenta involucrada.
3. Revisar los eventos de la misma IP y usuario 30 minutos antes y después del acceso.
4. Documentar el hallazgo en un incidente y dejar trazabilidad en la nota del analista.

## 3. Medidas Preventivas
- Restringir ventanas horarias de acceso remoto mediante políticas PAM o listas de control en VPN.
- Exigir doble factor (MFA) para conexiones SSH y paneles administrativos fuera del horario laboral.
- Aplicar principio de mínimo privilegio en `/etc/sudoers` y alertar ante cualquier rechazo.
