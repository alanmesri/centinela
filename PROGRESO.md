# PROGRESO — Centinela

Bitácora del proyecto. Claude la lee al inicio de cada sesión para retomar el trabajo.

## Estado actual

- **Nivel:** 0 — Preparación del entorno
- **Paso:** 3 — Creación de `CLAUDE.md` y `PROGRESO.md` (pendiente de commit y push)

## Siguiente paso

Hacer el primer commit y push de `CLAUDE.md` y `PROGRESO.md`. Luego iniciar el **Nivel 1**: ingesta del catálogo KEV de CISA y resumen en español con `claude -p`.

## Pasos completados

### Nivel 0 — Preparación del entorno
- [x] Paso 1: revisión del entorno (Ubuntu 24.04 en contenedor cloud; git, Python 3.13, GitHub CLI y Claude Code disponibles).
- [x] Paso 2: creación del repositorio `centinela` (público, con README y `.gitignore` de Python) y conexión a Claude Code mediante la GitHub App, limitada a este repositorio.
- [ ] Paso 3: `CLAUDE.md` y `PROGRESO.md` creados; falta commit y push.

## Conceptos cubiertos

- Entorno cloud efímero de Claude Code web y necesidad de persistir en GitHub.
- Terminal, comandos y opciones (`--version`).
- git, Python, GitHub y GitHub CLI (`gh`).
- Comandos de Claude Code (`/autocompact`) y contexto.
- GitHub App y principio de mínimo privilegio.
- `git clone`, `git log`, commit, staging (`git add`), diferencia entre `commit` y `push`.
- `CLAUDE.md` como instrucciones persistentes del proyecto.

## Notas

- Las sesiones nuevas deben iniciarse con el repositorio `centinela` seleccionado.
