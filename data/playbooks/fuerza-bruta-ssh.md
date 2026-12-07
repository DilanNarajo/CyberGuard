# Playbook Defensivo: Contención de Fuerza Bruta SSH y Password Spraying

**ID:** PB-SEC-001  
**MITRE ATT&CK:** T1110 (Brute Force) / T1110.003 (Password Spraying)  
**Severidad objetivo:** ALTA / CRÍTICA  

## 1. Indicadores de Compromiso (IoC)
- Más de 5 intentos fallidos de autenticación (`Failed password`) desde una misma IP en menos de 5 minutos.
- Intentos secuenciales sobre cuentas privilegiadas (`root`, `admin`, `postgres`, `oracle`, `backup`).
- Múltiples usuarios distintos atacados desde la misma IP origen (patrón de *Password Spraying*).

## 2. Acciones de Contención Inmediata (Defensivas)
1. **Verificar si algún intento fue exitoso (`Accepted password` / `Accepted publickey`)** desde la IP sospechosa.
2. **Bloquear temporalmente la IP** en el firewall perimetral o mediante política `Fail2Ban` (`bantime = 24h`, `maxretry = 5`).
3. **Registrar el incidente** en la base de datos SOC con evidencia del log y marca de tiempo.
4. Si una cuenta legítima recibió intentos masivos, **notificar al usuario y forzar rotación de credenciales**.

## 3. Medidas Preventivas y Endurecimiento (Hardening)
- Deshabilitar el acceso directo de `root` en `/etc/ssh/sshd_config` (`PermitRootLogin no`).
- Deshabilitar autenticación por contraseña (`PasswordAuthentication no`) y exigir llaves SSH Ed25519.
- Activar autenticación multifactor (MFA / PAM Google Authenticator o hardware keys).
- Restringir el puerto 22 a rangos de red corporativos o acceso mediante VPN / Bastion Host.
