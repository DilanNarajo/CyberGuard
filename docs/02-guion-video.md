# Parte 4 · Guion del video (unos 10 minutos)

**Antes de grabar:**
- Ten el servidor corriendo, con la consola mostrando `Proveedor IA activo: Groq`.
- Pulsa "Limpiar chat" en el Asistente y "Limpiar" en Actividad MCP, para que el registro empiece vacío.
- Pon el navegador en pantalla completa (F11) y el zoom al 110 %.
- **Entre pregunta y pregunta a la IA, deja pasar unos 20-30 segundos** (mientras explicas otro módulo) para no chocar con el límite de Groq.

Cada escena dice **qué mostrar** y **qué decir**. No tienes que leerlo palabra por palabra: dilo con tus palabras, pero cubre las mismas ideas.

---

### Escena 1 · Presentación y problema (0:00 – 1:00)
**Pantalla:** el Resumen de CyberGuard.

> "Hola, somos [nombres] y les presentamos CyberGuard, nuestra solución al Reto 8: un asistente inteligente de ciberseguridad construido con Model Context Protocol.
>
> El problema es este: las pymes y las universidades generan miles de líneas de logs todos los días (accesos SSH, peticiones web, bloqueos del firewall) y casi nunca tienen un equipo de seguridad que las revise. Los ataques pasan desapercibidos.
>
> CyberGuard funciona como un analista de seguridad asistido por IA: lee los logs, consulta una base de datos de eventos, investiga direcciones IP, registra incidentes y propone acciones preventivas. Todo en un entorno controlado, con datos simulados y sin ninguna acción ofensiva."

### Escena 2 · Arquitectura (1:00 – 2:45)
**Pantalla:** el diagrama de la Parte 1 (en una diapositiva o en el README).

> "Así está construido. Arriba está la interfaz web, que es lo que usa el analista. Se comunica por HTTP con el backend, hecho en Node.js con Express.
>
> El backend tiene dos piezas: el agente de IA, que conversa con el modelo de lenguaje (usamos Groq con el modelo gpt-oss-120b), y el cliente MCP.
>
> El cliente MCP se comunica con nuestro servidor MCP usando el protocolo JSON-RPC 2.0 por entrada y salida estándar, o sea stdio. El servidor corre como proceso hijo en la misma máquina, sin abrir puertos de red.
>
> El servidor MCP es el corazón del proyecto. Expone 8 herramientas, 4 recursos y 2 prompts, y es el único componente que accede a los datos: una base de datos SQLite con eventos, incidentes y reputación de IPs; archivos de logs y playbooks; y una API externa, ip-api.com, para geolocalizar IPs públicas.
>
> Lo más importante: la IA nunca toca la base de datos. Lo único que puede hacer es pedirle al servidor MCP que ejecute una herramienta, y el servidor valida cada parámetro antes de ejecutarla."

### Escena 3 · Conceptos MCP y flujo (2:45 – 3:45)
**Pantalla:** Actividad MCP, en la sección "Herramientas MCP".

> "MCP tiene tres conceptos. Las Tools son acciones, como analizar un log o registrar un incidente. Los Resources son contenido para leer, como un log o un playbook. Los Prompts son plantillas de tareas.
>
> Aquí se ven las 8 herramientas tal como el servidor se las anuncia al cliente, cada una con su descripción y sus parámetros. Con esa lista, la IA sabe qué puede hacer.
>
> El flujo es así: el usuario pregunta; el backend le envía al modelo la pregunta y la lista de herramientas; el modelo decide cuál usar; el cliente MCP la ejecuta en el servidor; y el resultado real vuelve al modelo, que redacta la respuesta."

### Escena 4 · Resumen (3:45 – 4:30)
**Pantalla:** el Resumen. Recorre las tarjetas y las gráficas, y pulsa **"Detectar patrones"**.

> "Este es el panel principal. Tenemos 20 eventos registrados, 6 alertas críticas, los incidentes abiertos y las IPs sospechosas. Las gráficas muestran los eventos por severidad y por tipo.
>
> Todo este panel se alimenta a través de MCP: el resumen es el Resource `cyberguard://soc/resumen`, y la tabla viene de la tool `consultar_eventos`.
>
> Con 'Detectar patrones' se ejecuta la tool de correlación, que cruza la base de datos con los archivos de log. Aquí aparecen las IPs reincidentes y las recomendaciones."

### Escena 5 · Logs (4:30 – 5:30)
**Pantalla:** Logs → elige `auth.log` → pulsa "Cargar archivo" → luego "Analizar log".

> "En el módulo de Logs se ve bien la diferencia entre Resource y Tool. Con 'Cargar archivo' leemos el log como un Resource, en crudo, tal cual está.
>
> Con 'Analizar log' ejecutamos la Tool `analizar_logs`, que procesa las líneas y detecta patrones: aquí encontró una fuerza bruta SSH desde 203.0.113.45 y un intento de escalar privilegios con sudo. Cada hallazgo trae su severidad, su técnica MITRE ATT&CK, una recomendación y las líneas de evidencia.
>
> También podemos pegar nuestras propias líneas de log y analizarlas en el momento."

### Escena 6 · Consulta IP y API externa (5:30 – 6:15)
**Pantalla:** Consulta IP → pulsa `203.0.113.45` → luego `8.8.8.8`.

> "En Consulta IP investigamos una dirección. La 203.0.113.45 tiene riesgo crítico, 92 sobre 100, con 5 eventos y un incidente asociado. Es una IP de laboratorio, de los rangos de documentación del RFC 5737.
>
> Si consultamos una IP pública como 8.8.8.8, el servidor MCP llama a la API externa ip-api.com y trae el país, el proveedor de internet y el ASN. Así integramos una fuente de datos externa y autorizada."

### Escena 7 · Asistente con IA (6:15 – 8:00)
**Pantalla:** Asistente. Haz 2 o 3 preguntas, dejando unos segundos entre una y otra:
1. *"Analiza el archivo web-access.log y dime qué ataques hay"*
2. *"Investiga la IP 185.220.101.45"*
3. *"Registra un incidente de severidad alta por fuerza bruta SSH desde 203.0.113.45"*. Después ve a **Incidentes** y muestra que apareció.

> "Ahora el asistente. Arriba se ve que el proveedor activo es Groq, con 8 herramientas MCP disponibles.
>
> Le pido que analice el log web. El modelo no inventa la respuesta: decidió usar la herramienta `analizar_logs`, como se ve abajo en la etiqueta, y con ese resultado real explica que hubo inyección SQL, path traversal y un escáner Nikto desde la IP 192.0.2.88.
>
> [Segunda pregunta] Ahora le pido investigar una IP, y eligió `consultar_ip`.
>
> [Tercera pregunta] Y también puede escribir en el sistema: le pido registrar un incidente, usa `registrar_incidente`, y si vamos al módulo de Incidentes, aquí está el nuevo incidente, guardado en la base de datos."

### Escena 8 · Prueba de que es real: Actividad MCP (8:00 – 8:45)
**Pantalla:** Actividad MCP → el registro de llamadas.

> "Esta es la evidencia de que no es una conversación simulada. Cada respuesta del asistente generó llamadas reales del cliente al servidor MCP: aquí están, con origen AI_AGENT, el método `tools/call`, la herramienta, el tiempo de ejecución y el estado. Las acciones de los botones aparecen con origen USER_ACTION.
>
> Y en la consola del servidor se ve cada llamada a Groq con los tokens consumidos."

### Escena 9 · Seguridad y pruebas (8:45 – 9:30)
**Pantalla:** en el Asistente, escribe *"Analiza el archivo ../../.env"*. Luego muestra la terminal con `npm test`.

> "La seguridad es fundamental en un proyecto de ciberseguridad. Si alguien intenta usar la IA para leer un archivo fuera de la carpeta permitida, el servidor MCP lo bloquea como path traversal.
>
> Además: validamos todos los parámetros con zod, usamos consultas SQL parametrizadas, registramos cada operación en una tabla de auditoría, y la llave de la IA solo existe en el servidor; nunca viaja al navegador ni se puede cambiar desde la web.
>
> Tenemos 12 pruebas automáticas: 7 del servidor MCP y 5 del agente de IA, que usan un proveedor simulado para no gastar la llave. Todas pasan."

### Escena 10 · Conclusiones (9:30 – 10:00)
**Pantalla:** de vuelta al Resumen.

> "Para cerrar: aprendimos que MCP separa la inteligencia artificial de los datos. El modelo razona y el servidor ejecuta y valida. Gracias a eso podemos cambiar de Groq a Claude o a Gemini modificando una sola línea de configuración.
>
> Como limitaciones, los datos son simulados, no hay inicio de sesión con roles y el plan gratuito de Groq tiene límite de uso por minuto.
>
> Como mejoras, proponemos autenticación, conectar fuentes reales de amenazas como abuse.ch, aprobación humana antes de crear incidentes y despliegue con Docker. Muchas gracias."

---

# Parte 5 · Consejos para grabar

- **Grabar en Windows:** Win+Alt+R (Xbox Game Bar) graba la ventana. Para pantalla completa y micrófono con más control, usa OBS Studio.
- **Graba por escenas** y luego une los clips. Si algo sale mal, repites solo esa escena.
- **Si aparece la franja amarilla** ("orquestador local"), es el límite de Groq. Corta, espera 30 segundos y repite la escena.
- **Repartición sugerida para 3 personas:** integrante 1, escenas 1-3; integrante 2, escenas 4-7; integrante 3, escenas 8-10.
- **Practica en voz alta** el flujo de 8 pasos y la diferencia entre Tool y Resource. Son las preguntas más probables del profesor.

Si quieres, lo convierto en un documento para imprimirlo o compartirlo con tu equipo mientras graban.