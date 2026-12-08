# PROGRESO — Centinela

Bitácora del proyecto. Claude la lee al inicio de cada sesión para retomar el trabajo.

## Estado actual

- **Nivel:** 2 — Enriquecimiento con CVSS y EPSS, findings GRC en JSON validado
- **Paso:** 2 — Módulo de enriquecimiento (completado)

## Siguiente paso

Nivel 2, Paso 3: Claude redacta cada caso como finding GRC en JSON (riesgo, impacto, recomendación) y se valida con un esquema.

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
- Avisos de permiso de Claude Code (Claude ejecuta comandos; el usuario aprueba).

## Notas

- Las sesiones nuevas deben iniciarse con el repositorio `centinela` seleccionado y el entorno `centinela`.
- Metodología ajustada: Claude ejecuta los comandos rutinarios; el foco está en los conceptos de Claude Code para construir agentes.
