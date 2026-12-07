# Cómo colaborar en el proyecto

## 1. Primera vez

```bash
git clone https://github.com/DilanNarajo/CyberGuard.git
cd CyberGuard
npm install        # instala dependencias y compila la interfaz (web/dist)
npm run seed       # crea la base SQLite con datos simulados
copy .env.example .env   # en Windows; en Linux/Mac: cp .env.example .env
```

Cada integrante pone **su propia** llave de IA en su `.env` (por ejemplo `GROQ_API_KEY`).
El `.env` está en `.gitignore`: **nunca** se sube. Sin llave, el asistente funciona en modo local.

```bash
npm start          # http://localhost:3080
npm test           # 12 pruebas
```

## 2. Flujo de trabajo con ramas

No trabajar directamente sobre `main`. Para cada cambio:

```bash
git checkout main
git pull                         # traer lo último
git checkout -b mejora/nombre-corto
# ... hacer cambios ...
npm test                         # que todo siga pasando
git add .
git commit -m "Describe el cambio"
git push -u origin mejora/nombre-corto
```

Luego, en GitHub, abrir un **Pull Request** hacia `main`. El otro integrante lo revisa y lo aprueba antes de unirlo.

## 3. Trabajar en la interfaz

```bash
npm start          # terminal 1: backend + servidor MCP
npm run dev:web    # terminal 2: interfaz con recarga en caliente en http://localhost:5173
```

Antes de terminar, compilar con `npm run build` para comprobar que no hay errores de TypeScript.

## 4. Reglas del equipo

- Nunca subir llaves, contraseñas ni el `.env`.
- Solo datos simulados o de laboratorio: nada de logs reales de empresas.
- Las herramientas son **defensivas**: no agregar funciones ofensivas (escaneo de terceros, explotación).
- Si cambias una tool MCP, actualiza su prueba en `tests/`.
