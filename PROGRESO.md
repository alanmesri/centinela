# PROGRESO — Centinela

Bitácora del proyecto. Claude la lee al inicio de cada sesión para retomar el trabajo.

## Estado actual

- **Nivel:** 1 — Ingesta del catálogo KEV y resumen con `claude -p`
- **Paso:** 2 — Script de descarga y detección de nuevas (completado)

## Siguiente paso

Nivel 1, Paso 3: agregar el resumen en español con `claude -p` a `centinela.py`.

## Pasos completados

### Nivel 0 — Preparación del entorno
- [x] Paso 1: revisión del entorno (Ubuntu 24.04 en contenedor cloud; git, Python 3.13, GitHub CLI y Claude Code disponibles).
- [x] Paso 2: creación del repositorio `centinela` (público, con README y `.gitignore` de Python) y conexión a Claude Code mediante la GitHub App, limitada a este repositorio.
- [x] Paso 3: `CLAUDE.md` y `PROGRESO.md` creados, primer commit y push a `main`.

### Nivel 1 — Ingesta del KEV y resumen con `claude -p`
- [x] Paso 1: qué es el KEV, estructura JSON del catálogo. Entorno `centinela` creado con acceso a www.cisa.gov.
- [x] Paso 2: `centinela.py` descarga el KEV y detecta CVEs nuevos usando `datos/vistos.json` como estado.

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
- Avisos de permiso de Claude Code (Claude ejecuta comandos; el usuario aprueba).

## Notas

- Las sesiones nuevas deben iniciarse con el repositorio `centinela` seleccionado y el entorno `centinela`.
- Metodología ajustada: Claude ejecuta los comandos rutinarios; el foco está en los conceptos de Claude Code para construir agentes.
