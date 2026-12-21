# PROGRESO — Centinela

Bitácora del proyecto. Claude la lee al inicio de cada sesión para retomar el trabajo.

## Estado actual

- **Nivel:** 4 — Exposición propia: inventario ficticio, OSV.dev y skills
- **Paso:** 0 — Por iniciar

## Siguiente paso

Antes de iniciar el Nivel 4, hacer una pregunta rápida de repaso sobre los dos conceptos pendientes del Nivel 3 (ver abajo). Luego iniciar el **Nivel 4**: diseñar el inventario ficticio y explicar el cruce finding ↔ activo.

## Pasos completados

### Nivel 0 — Preparación del entorno
- [x] Paso 1: revisión del entorno (Ubuntu 24.04 en contenedor cloud; git, Python 3.13, GitHub CLI y Claude Code disponibles).
- [x] Paso 2: creación del repositorio `centinela` (público, con README y `.gitignore` de Python) y conexión a Claude Code mediante la GitHub App, limitada a este repositorio.
- [x] Paso 3: `CLAUDE.md` y `PROGRESO.md` creados, primer commit y push a `main`.

### Nivel 1 — Ingesta del KEV y resumen con `claude -p`
- [x] Paso 1: qué es el KEV, estructura JSON del catálogo. Entorno `centinela` creado con acceso a www.cisa.gov.
- [x] Paso 2: `centinela.py` descarga el KEV y detecta CVEs nuevos usando `datos/vistos.json` como estado.
- [x] Paso 3: primer `claude -p` manual; integración en el script con prompt de reglas medibles, validador de formato, carpeta neutral y resúmenes en `datos/resumenes/`.
- [x] Cierre: recorrido completo del código y preguntas de comprobación. **Nivel 1 cerrado.**
  - Repasar: el aislamiento de contexto (carpeta neutral) evita que el `CLAUDE.md` del repo contamine al resumidor; no es una optimización de recursos.

### Nivel 2 — Enriquecimiento y findings GRC
- [x] Paso 1: CVSS (NVD) y EPSS (FIRST); hosts agregados al entorno `centinela`. Regla de CVSS acordada: v3.1 > v4.0 > v3.0; Primary (NVD) antes que Secondary (fabricante); registrar versión y fuente.
- [x] Paso 2: módulo `enriquecimiento.py` (CVSS con la regla, EPSS en una sola consulta, pausa para el límite de NVD, datos faltantes = None).
- [x] Paso 3: `findings.py` — riesgo calculado por Python (Crítico: CVSS ≥ 9 o EPSS ≥ 10 % o ransomware; Alto: CVSS ≥ 7 o EPSS ≥ 1 %; Medio: resto; sin datos: Alto), textos redactados por Claude Sonnet sin herramientas con `--json-schema`, validación con `jsonschema`, salida en `datos/findings/<CVE>.json`. `requirements.txt` creado.
- [x] Cierre: recorrido completo y preguntas de comprobación. **Nivel 2 cerrado.**
  - Repasar: `--tools ""` tiene dos beneficios (mínimo privilegio y menor consumo de cupo); la regla que hace Crítico a un CVE con EPSS 12 % es el umbral de EPSS (≥ 10 %), no el CVSS.

### Nivel 3 — Automatización
- [x] Paso 1: autenticación de Claude en GitHub Actions analizada. Se descartó el token de suscripción porque Claude Code en la computadora del autor usa una cuenta corporativa (separación de identidades). Se eligió la opción B: tarea programada de Claude Code web.
- [x] Paso 2: excepción "Ejecuciones automáticas" en `CLAUDE.md`; tarea programada "Centinela diario" (todos los días 7:44 hora de Argentina, Sonnet, entorno `centinela`, repo asignado en la configuración de la tarea). Tres pruebas: (1) push 403 por clonar sin permiso, (2) sin herramienta para conectar el repo, (3) éxito con el repo asignado en la configuración: 5 findings, consumo ~US$ 0.18 equivalentes. Atraso de 43 CVEs procesándose de a 5 por día.
- [x] Paso 3: `publicar_issues.py` + `.github/workflows/issues.yml` (se dispara con push a `datos/findings/`; permisos `contents: read` e `issues: write`; checkout fijado por commit; cuerpo del Issue por archivo; sin duplicados). Primera ejecución: 4 Issues creados (#1 a #4). Idempotencia comprobada el 21/12: la ejecución diaria trajo 5 Altos y no se duplicaron Issues.
- [x] Paso 4: `generar_informe.py` (HTML estático, escape contra XSS, `sitio/` ignorado por git) + `.github/workflows/pages.yml` (permisos `pages: write` e `id-token: write`, acciones fijadas por commit). Pages activado con fuente "GitHub Actions". Primera publicación exitosa: https://alanmesri.github.io/centinela/
- [x] Cierre: recorrido completo y preguntas de comprobación. **Nivel 3 cerrado.**
  - Repasar: (a) un texto que lee la IA nunca puede otorgarle permisos; los accesos los asigna una persona en la configuración (segregación solicitud/aprobación, defensa ante prompt injection). (b) Un dato externo malicioso se defiende en cada punto de uso: `--tools ""` y bloque DATOS (Claude), `escape()` (página web, XSS), `--body-file` (Issue, inyección de comandos).
  - Riesgo residual anotado: si la tarea programada deja de correr, nadie se entera (falta un "latido" o heartbeat).

## Conceptos cubiertos

- Entorno cloud efímero de Claude Code web y necesidad de persistir en GitHub.
- Terminal, comandos y opciones (`--version`).
- git, Python, GitHub y GitHub CLI (`gh`).
- Comandos de Claude Code (`/autocompact`) y contexto.
- GitHub App y principio de mínimo privilegio.
- `git clone`, `git log`, commit, staging (`git add`), diferencia entre `commit` y `push`.
- `CLAUDE.md` como instrucciones persistentes del proyecto.
- Markdown (`.md`).
- Ramas (`main`), remoto (`origin`), `git status`, `git push`.
- Hooks de Claude Code (recordatorio automático de cambios sin guardar).
- Entornos cloud y lista de sitios permitidos (control de salida de red).
- KEV de CISA y formato JSON (objetos, listas, clave-valor).
- Script de Python con estado persistente (línea base y detección de cambios).
- Modo headless (`claude -p`), `--max-turns`, código de salida, prompt con rol/tarea/restricción/contexto.
- Restricciones medibles y validación por código de la salida de la IA.
- `CLAUDE.md` afecta a toda instancia de Claude en la carpeta (por eso el resumidor usa una carpeta neutral).
- CVSS (versiones, vector, Primary vs Secondary) y EPSS (probabilidad, percentil); riesgo = gravedad × probabilidad.
- Módulos de Python (`import` de un archivo propio) y separación de responsabilidades.
- Salida estructurada: `--output-format json`, `--json-schema`, `structured_output`; esquemas JSON y validación con `jsonschema`.
- Consumo de cupo: `total_cost_usd` como indicador; elección de modelo (`--model`) y `--tools ""` (sin herramientas = menor consumo y mínimo privilegio).
- Prompt injection y separación datos/instrucciones en el prompt.
- Tareas programadas de Claude Code: instrucción autosuficiente, sesión nueva por ejecución, permisos de repo asignados en la configuración (no desde el texto de la instrucción).
- El plan de suscripción tiene cupo, no cobro por uso; `total_cost_usd` es un equivalente. El uso adicional (extra usage) debe estar desactivado.
- GitHub Actions: workflow YAML, disparadores (`push` con `paths`, `workflow_dispatch`), `permissions`, `GITHUB_TOKEN` temporal, `concurrency`, fijar acciones por commit, idempotencia.
- Avisos de permiso de Claude Code (Claude ejecuta comandos; el usuario aprueba).

## Notas

- Uso manual actual: pedir en el chat `python3 centinela.py` (opcional `--max N`); los findings quedan en `datos/findings/` y hay que hacer commit y push para que lleguen a GitHub.

- Las sesiones nuevas deben iniciarse con el repositorio `centinela` seleccionado y el entorno `centinela`.
- Metodología ajustada: Claude ejecuta los comandos rutinarios; el foco está en los conceptos de Claude Code para construir agentes.
