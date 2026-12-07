# Enunciado original — Actividad práctica MCP (Volumen 2)

> Enunciado entregado por el profesor (pegado en el chat el 2026-11-24).
> Nota: en el texto pegado, las viñetas de "Funcionalidades esperadas", "La aplicación deberá contemplar",
> "Arquitectura esperada", "Requisitos técnicos" y "Sustentación" llegaron agrupadas al final y en orden inverso.
> Aquí quedan reubicadas en su sección, sin cambiar su redacción. Si hay duda, confirmar con el PDF de la guía.

---

## Reconstrucción ordenada

### Ejemplos de la guía (Volumen 2)
- Consulta de noticias mediante RSS: servidor MCP que consume fuentes externas, procesa, filtra noticias y permite consultarlas con un modelo de IA.
- Conversor de unidades y divisas: servidor MCP con herramientas de conversión y consulta de unidades y monedas.
- Gestor de notas: servidor MCP para consultar, crear, modificar y gestionar información almacenada en archivos.

### 1. Actividad
Cada equipo (máx. 3 integrantes) selecciona y desarrolla **uno** de nueve retos. Propósito: solución funcional que integre IA, servidores MCP, herramientas, recursos, bases de datos, APIs e interfaz gráfica propia.

**RETO 1. Asistente Académico UNIAJC** (Avanzado) — consultar información universitaria en lenguaje natural (horarios, calendario, programas, asignaturas, reglamentos, documentos).
- Consultar información académica almacenada en bases de datos.
- Buscar información en documentos institucionales.
- Consultar horarios, asignaturas y calendario académico mediante Tools MCP.
- Utilizar Resources para exponer documentos e información de referencia.
- Responder preguntas de los estudiantes de manera contextualizada.
- Interfaz: portal académico con dashboard, calendario, módulos de consulta y asistente conversacional.

**RETO 2. Inventario para pequeñas empresas** (Intermedio) — servidor MCP + SQLite.
- Registrar, consultar y actualizar productos.
- Gestionar entradas y salidas de inventario.
- Identificar productos con existencias inferiores al mínimo.
- Generar reportes de inventario.
- Consultar movimientos y registros históricos.
- Implementar validaciones para evitar inconsistencias.
- Interfaz: dashboard de existencias, catálogo, formularios, alertas de stock bajo, historial y asistente IA.

**RETO 3. Dashboard de métricas personales** (Intermedio) — CSV, hojas de cálculo o APIs públicas.
- Leer y procesar archivos CSV.
- Integrar diferentes fuentes de información.
- Calcular indicadores y métricas.
- Consultar información mediante herramientas MCP.
- Generar reportes y visualizaciones.
- Permitir preguntas en lenguaje natural sobre los datos.
- Interfaz: dashboard analítico con gráficas, indicadores, filtros, importación de archivos y asistente IA.

**RETO 4. Bot de soporte técnico** (Avanzado) — base de conocimiento Markdown, manuales, FAQ + SQLite de tickets.
- Consultar documentos técnicos y manuales.
- Buscar incidentes similares en el historial de tickets.
- Clasificar solicitudes según su tipo de problema.
- Consultar soluciones mediante herramientas MCP.
- Registrar nuevos incidentes.
- Recomendar procedimientos de solución.
- Generar un historial de solicitudes y respuestas.
- Interfaz: mesa de ayuda con tickets, clasificación, panel de pendientes, base de conocimiento y chat.

**RETO 5. Monitor de tendencias digitales** (Avanzado) — RSS, motores de búsqueda y APIs.
- Consultar diferentes fuentes RSS.
- Integrar servicios de búsqueda mediante APIs.
- Filtrar información por palabras clave, categorías o fechas.
- Identificar temas recurrentes.
- Generar reportes de tendencias.
- Presentar resultados organizados por fuente y temática.
- Interfaz: noticias recientes, filtros por industria, indicadores, gráficas e informes con IA.

**RETO 6. Gestor de tesis y referencias** (Básico–Intermedio) — repositorio de PDF, artículos y referencias.
- Consultar documentos PDF almacenados.
- Organizar artículos por autor, título, año o temática.
- Gestionar referencias bibliográficas.
- Generar citas en formatos APA o MLA.
- Buscar documentos relacionados con una temática.
- Crear fichas de lectura y resúmenes.
- Interfaz: biblioteca digital, buscador, referencias, fichas de lectura y asistente IA.

**RETO 7. Smart City – movilidad urbana** (Avanzado) — APIs de clima, tráfico, incidentes viales y mapas.
- Consultar información de movilidad mediante APIs.
- Obtener información meteorológica.
- Consultar incidentes viales disponibles.
- Identificar zonas o trayectos con posibles dificultades.
- Generar recomendaciones a partir de los datos consultados.
- Presentar información en un dashboard o mapa interactivo.
- Interfaz: centro de monitoreo con mapa interactivo, clima, incidentes, rutas y asistente IA.

**RETO 8. CyberGuard – asistente de ciberseguridad** (Avanzado) — logs, bases de eventos, incidentes simulados.
- Leer y procesar archivos de logs.
- Consultar registros de eventos en una base de datos.
- Identificar patrones como intentos repetidos de autenticación fallida.
- Consultar información asociada a eventos o direcciones IP mediante fuentes autorizadas.
- Generar alertas y reportes de incidentes.
- Proponer recomendaciones preventivas.
- Interfaz: centro de monitoreo de seguridad con dashboard de eventos, alertas, historial, análisis de logs y asistente IA.
- Debe trabajar con datos de prueba o entornos autorizados, sin acciones ofensivas ni destructivas.

**RETO 9. Business Intelligence** (Avanzado) — SQL, Excel/CSV; ventas, clientes, inventarios, costos, rentabilidad.
- Conectar el servidor MCP a una base de datos empresarial.
- Consultar información de ventas, clientes y productos.
- Implementar herramientas para calcular indicadores de negocio.
- Permitir consultas en lenguaje natural.
- Generar reportes y visualizaciones.
- Identificar tendencias y oportunidades.
- Incorporar controles para evitar consultas o modificaciones no autorizadas.
- Interfaz: dashboard ejecutivo con ventas, rentabilidad, clientes, gráficas, filtros y asistente IA.

### 2. Requisito obligatorio: interfaz propia (para los 9 retos)
"No quiero que todos los equipos terminen presentando únicamente un chatbot con una caja de texto."
La aplicación deberá contemplar, según corresponda:
- Página principal o dashboard.
- Navegación y módulos funcionales.
- Formularios, filtros, tablas, gráficas o mapas.
- Un asistente conversacional integrado.
- Visualización de resultados obtenidos mediante las herramientas MCP.
- Mensajes de confirmación, validaciones y manejo de errores.

**Arquitectura esperada** — comunicación entre: interfaz/frontend · backend y lógica de negocio · modelo de IA · cliente MCP · servidor MCP · Tools y Resources · bases de datos, APIs, archivos o servicios externos. Explicar cómo se comunican y la responsabilidad de cada uno.
**Importante:** la interfaz no debe limitarse a mostrar respuestas de IA; se debe evidenciar que el modelo usa herramientas MCP que ejecutan operaciones reales.

### 3. Requisitos técnicos mínimos
- Implementar un servidor MCP funcional.
- Desarrollar **como mínimo tres Tools** que ejecuten operaciones concretas.
- Implementar Resources cuando se expongan documentos, archivos o información estructurada.
- Conectar con una base de datos, archivos o una API externa.
- Integrar el servidor MCP con Claude u otro cliente compatible.
- Desarrollar una interfaz gráfica propia.
- Implementar validaciones y manejo de errores.
- Documentar la arquitectura y los componentes.
- Realizar pruebas que demuestren el funcionamiento.
- Se valorará especialmente: **fuentes de información reales, calidad de la arquitectura, seguridad e integración entre componentes.**

### 4. Sustentación (próxima clase)
1. Planteamiento del problema.
2. Objetivo y alcance.
3. Arquitectura (diagrama: frontend, backend, modelo IA, cliente MCP, servidor MCP, Tools, Resources, fuentes).
4. Implementación de MCP (cómo se construyó el servidor, qué tools, cómo se comunica).
5. Tecnologías utilizadas (justificación).
6. Interfaz gráfica (navegación y funcionalidades).
7. Demostración funcional en vivo (interacción con IA y ejecución de tools MCP).
8. Pruebas y resultados (escenarios, resultados, dificultades).
9. Conclusiones (aprendizajes, limitaciones, mejoras).

### 5. Criterios de evaluación
| Criterio | % |
|---|---|
| Arquitectura e implementación MCP | 30 % |
| Funcionamiento e integración de Tools y Resources | 20 % |
| Interfaz propia y experiencia de usuario | 20 % |
| Integración de IA y fuentes de datos | 15 % |
| Pruebas, seguridad y manejo de errores | 10 % |
| Sustentación y dominio técnico | 5 % |

### 6. Consideraciones finales (frases clave del profesor)
- "Aborden el proyecto como si estuvieran desarrollando un producto tecnológico para una empresa o un cliente real."
- "No se queden únicamente en construir un CRUD o conectar un chatbot."
- "No será suficiente presentar una conversación con un modelo de IA que simule las funcionalidades."
- "El componente central será la implementación y utilización correcta del protocolo MCP."
- Todos los integrantes participan en la sustentación y deben dominar arquitectura e implementación.
- Se valora: creatividad, calidad técnica, UX, seguridad y resolución de problemas reales.
