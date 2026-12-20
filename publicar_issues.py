"""Centinela — Nivel 3: abre un Issue de GitHub por cada finding Crítico que todavía no tenga uno.

Se ejecuta dentro de la GitHub Action .github/workflows/issues.yml, que entrega el permiso
temporal de GitHub (GH_TOKEN). Usa la herramienta de terminal 'gh', que ya viene instalada en GitHub.

Uso:
    python3 publicar_issues.py             # crea los Issues que falten
    python3 publicar_issues.py --simular   # muestra qué crearía, sin crear nada
"""

import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path

CARPETA_FINDINGS = Path(__file__).parent / "datos" / "findings"
NIVEL_A_PUBLICAR = "Crítico"
ETIQUETAS = {
    "centinela": ("0e8a16", "Generado automáticamente por Centinela"),
    "riesgo: crítico": ("b60205", "Finding con nivel de riesgo Crítico"),
}
PATRON_CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def gh(*argumentos):
    """Ejecuta un comando de la herramienta 'gh' y devuelve su salida. Si falla, lanza un error."""
    resultado = subprocess.run(["gh", *argumentos], capture_output=True, text=True)
    if resultado.returncode != 0:
        raise RuntimeError(f"gh {argumentos[0]} falló: {resultado.stderr.strip()}")
    return resultado.stdout


def cargar_criticos():
    """Devuelve los findings de nivel Crítico, ordenados por plazo de remediación."""
    findings = [json.loads(ruta.read_text(encoding="utf-8")) for ruta in CARPETA_FINDINGS.glob("*.json")]
    criticos = [f for f in findings if f["nivel_riesgo"] == NIVEL_A_PUBLICAR]
    return sorted(criticos, key=lambda f: f["plazo_remediacion"])


def cves_con_issue():
    """Devuelve los CVEs que ya tienen un Issue de Centinela (abierto o cerrado), para no duplicar."""
    salida = gh("issue", "list", "--label", "centinela", "--state", "all", "--limit", "1000", "--json", "title")
    cves = set()
    for issue in json.loads(salida):
        cves.update(PATRON_CVE.findall(issue["title"]))
    return cves


def asegurar_etiquetas():
    """Crea las etiquetas si no existen (--force las actualiza sin error si ya existen)."""
    for nombre, (color, descripcion) in ETIQUETAS.items():
        gh("label", "create", nombre, "--color", color, "--description", descripcion, "--force")


def cuerpo_issue(f):
    """Arma el texto Markdown del Issue a partir del finding."""
    cvss, epss = f["datos_fuente"]["cvss"], f["datos_fuente"]["epss"]
    lineas_evidencia = []
    if cvss:
        lineas_evidencia.append(f"- **CVSS:** {cvss['puntaje']} {cvss['severidad']} (v{cvss['version']}, fuente: {cvss['fuente']}) — `{cvss['vector']}`")
    else:
        lineas_evidencia.append("- **CVSS:** sin dato")
    if epss:
        lineas_evidencia.append(f"- **EPSS:** {epss['probabilidad']:.1%} (percentil {epss['percentil']:.0%}, {epss['fecha']})")
    else:
        lineas_evidencia.append("- **EPSS:** sin dato")
    lineas_evidencia.append(f"- **Uso conocido en ransomware:** {f['datos_fuente']['ransomware']}")
    lineas_evidencia.append(f"- **Incorporado al KEV:** {f['datos_fuente']['fecha_kev']}")
    for aviso in f["datos_fuente"]["avisos"]:
        lineas_evidencia.append(f"- ⚠️ {aviso}")

    referencias = "\n".join(f"- {url}" for url in f["referencias"])
    return f"""**Producto:** {f['producto']}
**Nivel de riesgo:** {f['nivel_riesgo']}
**Plazo de remediación (CISA):** {f['plazo_remediacion']}

### Justificación del riesgo
{f['justificacion_riesgo']}

### Descripción
{f['descripcion']}

### Impacto
{f['impacto']}

### Recomendación
{f['recomendacion']}

### Evidencia
{chr(10).join(lineas_evidencia)}

### Referencias
{referencias}

---
*Finding generado por Centinela el {f['generado']['fecha']} (textos redactados con el modelo {f['generado']['modelo']}; nivel de riesgo calculado por la metodología fija). Archivo fuente: `datos/findings/{f['cve']}.json`.*
"""


def crear_issue(f):
    """Crea el Issue. El cuerpo se pasa como archivo, nunca dentro del comando (defensa contra inyección)."""
    titulo = f"[{f['nivel_riesgo']}] {f['cve']} — {f['producto']} (plazo {f['plazo_remediacion']})"
    with tempfile.NamedTemporaryFile("w", suffix=".md", encoding="utf-8", delete=False) as archivo:
        archivo.write(cuerpo_issue(f))
        ruta_cuerpo = archivo.name
    try:
        url = gh("issue", "create", "--title", titulo, "--body-file", ruta_cuerpo,
                 "--label", "centinela", "--label", "riesgo: crítico").strip()
    finally:
        Path(ruta_cuerpo).unlink(missing_ok=True)
    return url


def main():
    parser = argparse.ArgumentParser(description="Abre un Issue por cada finding Crítico sin Issue.")
    parser.add_argument("--simular", action="store_true", help="muestra qué Issues crearía, sin crearlos")
    args = parser.parse_args()

    criticos = cargar_criticos()
    print(f"{len(criticos)} findings de nivel {NIVEL_A_PUBLICAR}.")

    if args.simular:
        for f in criticos:
            print(f"  [simulación] crearía: [{f['nivel_riesgo']}] {f['cve']} — {f['producto']}")
        print("\n--- Ejemplo de cuerpo del primer Issue ---\n")
        if criticos:
            print(cuerpo_issue(criticos[0]))
        return

    asegurar_etiquetas()
    existentes = cves_con_issue()
    pendientes = [f for f in criticos if f["cve"] not in existentes]
    print(f"{len(existentes)} ya tienen Issue; se crearán {len(pendientes)}.")

    for f in pendientes:
        print(f"  ✓ {f['cve']}: {crear_issue(f)}")


if __name__ == "__main__":
    main()
