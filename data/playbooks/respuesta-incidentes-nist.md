# Playbook Defensivo: Ciclo de Respuesta a Incidentes (NIST SP 800-61)

**ID:** PB-SEC-003  
**Marco de referencia:** NIST SP 800-61 Rev. 2  
**Uso:** Procedimiento estándar del SOC CyberGuard  

## Fases del Ciclo Defensivo
1. **Preparación:** Inventario de activos, centralización de logs (`auth.log`, `web-access.log`, `firewall.log`), políticas de mínimo privilegio y herramientas de monitoreo MCP.
2. **Detección y Análisis:** Correlación continua de eventos en SQLite y archivos de log, enriquecimiento de IPs con fuentes OSINT autorizadas y clasificación por severidad (`CRITICA`, `ALTA`, `MEDIA`, `BAJA`).
3. **Contención, Erradicación y Recuperación:**
   - Cambiar estado del incidente a `EN_INVESTIGACION` y luego `CONTENIDO`.
   - Aislar cuentas comprometidas o bloquear IPs agresoras en controles perimetrales autorizados.
   - Aplicar parches o reglas de endurecimiento antes de cerrar como `RESUELTO`.
4. **Actividad Post-Incidente:** Generar reporte ejecutivo mediante `generar_reporte_seguridad`, documentar lecciones aprendidas y actualizar reglas de detección.

## Principio Ético de CyberGuard
CyberGuard opera estrictamente bajo enfoque **Blue Team / Defensivo** sobre datos autorizados o entornos de prueba controlados. Nunca ejecuta escaneos ofensivos ni acciones destructivas contra terceros.
