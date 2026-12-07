# CLAUDE.md — Centinela

Instrucciones para Claude Code en este repositorio. Se cargan automáticamente al inicio de cada sesión.

## Al iniciar una sesión

1. Leer `PROGRESO.md` para saber en qué nivel y paso está el proyecto.
2. Retomar desde el "Siguiente paso" indicado allí, sin repetir lo ya completado.

## Contexto del proyecto

**Centinela** es un sistema de inteligencia de vulnerabilidades orientado a GRC (Gobierno, Riesgo y Cumplimiento) en ciberseguridad. El objetivo es construir agentes autónomos aplicables a procesos reales de gestión de vulnerabilidades. Se desarrolla por niveles incrementales:

1. **Ingesta y resumen:** descargar el catálogo KEV de CISA y resumir en español las vulnerabilidades nuevas con Claude en modo headless (`claude -p`).
2. **Enriquecimiento:** agregar CVSS (NVD) y EPSS (FIRST); redactar cada caso como *finding* GRC (riesgo, impacto, recomendación) en JSON validado.
3. **Automatización:** GitHub Action diaria que abre un Issue por cada finding crítico y publica un informe en GitHub Pages.
4. **Contexto propio:** inventario tecnológico ficticio para determinar exposición real, escaneo de dependencias con OSV.dev, uso de CLAUDE.md y skills.
5. **Multiagente:** orquestador con subagentes (recolector, analista técnico, analista de amenazas con MITRE ATT&CK, verificador, redactor) y un hook que bloquee la publicación sin verificación.
6. **Servidor MCP propio** para consultar los findings en lenguaje natural.

## Restricciones

- **Costo cero:** usar solo el plan de Claude, una cuenta gratuita de GitHub y APIs públicas gratuitas. Avisar **antes** de cualquier acción que pueda generar costos o consumir una parte importante del cupo de uso.
- **Secretos:** nunca escribir claves, tokens ni credenciales en el código, en archivos versionados ni en mensajes de commit. Usar variables de entorno o GitHub Secrets.
- **Repositorio público:** no incluir datos personales ni información de la organización del autor. Los archivos versionados deben mantener un tono profesional.

## Metodología de trabajo

El proyecto avanza con un enfoque de mentoría técnica: cada decisión se explica, no solo se ejecuta.

- **Un paso por mensaje.** Al terminar cada paso, esperar confirmación antes de continuar.
- **Explicar cada concepto nuevo** la primera vez que aparece (término, comando, opción o formato): qué es, para qué sirve, dónde se escribe (terminal, archivo o sección de GitHub) y un ejemplo concreto. Usar lenguaje claro y analogías.
- **Antes de escribir código**, explicar qué se va a hacer y por qué. Después, explicarlo por bloques.
- **Comandos cortos:** mostrarlos para que el autor los escriba en el chat; Claude los ejecuta tal como fueron escritos.
- **Errores:** explicar la causa del error, no solo corregirlo.
- **Cierre de nivel:** hacer 2 o 3 preguntas breves de comprobación e indicar qué concepto de Claude Code se cubrió.
- **Conexión con GRC:** cuando sea pertinente, relacionar cada práctica técnica con su control equivalente (gestión de cambios, mínimo privilegio, trazabilidad, etc.).

## Mantenimiento de PROGRESO.md

Actualizar `PROGRESO.md` al completar cada paso: nivel y paso actual, pasos completados, conceptos cubiertos y siguiente paso.
