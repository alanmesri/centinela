# PROGRESO — Centinela

Bitácora del proyecto. Claude la lee al inicio de cada sesión para retomar el trabajo.

## Estado actual

- **Nivel:** 2 — Enriquecimiento con CVSS y EPSS, findings GRC en JSON validado
- **Paso:** 0 — Por iniciar

## Siguiente paso

Iniciar el **Nivel 2**: explicar CVSS (NVD) y EPSS (FIRST); agregar `services.nvd.nist.gov` y `api.first.org` al entorno `centinela` con aprobación.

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
- Avisos de permiso de Claude Code (Claude ejecuta comandos; el usuario aprueba).

## Notas

- Las sesiones nuevas deben iniciarse con el repositorio `centinela` seleccionado y el entorno `centinela`.
- Metodología ajustada: Claude ejecuta los comandos rutinarios; el foco está en los conceptos de Claude Code para construir agentes.
