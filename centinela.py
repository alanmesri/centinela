"""Centinela — Nivel 1: detección de vulnerabilidades nuevas en el catálogo KEV de CISA
y resumen en español con Claude en modo headless (claude -p).

Uso:
    python3 centinela.py            # procesa hasta 5 vulnerabilidades nuevas
    python3 centinela.py --max 10   # cambia el máximo a procesar
"""

import argparse
import json
import subprocess
import tempfile
import urllib.request
from datetime import date
from pathlib import Path

# --- Configuración ---------------------------------------------------------

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
RUTA_VISTOS = Path(__file__).parent / "datos" / "vistos.json"
CARPETA_RESUMENES = Path(__file__).parent / "datos" / "resumenes"

# Reglas medibles del resumen: el prompt las pide y validar_resumen() las comprueba.
LINEAS_RESUMEN = 3
MAX_CARACTERES_POR_LINEA = 200
TIEMPO_LIMITE_CLAUDE = 120  # segundos

PLANTILLA_PROMPT = """Eres analista de GRC en ciberseguridad. Resume en español esta vulnerabilidad del catálogo KEV de CISA.

Reglas de formato (obligatorias):
- Exactamente {lineas} líneas, sin líneas vacías.
- Línea 1: qué es la vulnerabilidad y qué producto afecta.
- Línea 2: impacto para la organización.
- Línea 3: acción recomendada y plazo de CISA.
- Cada línea con un máximo de {max_caracteres} caracteres.
- Texto plano: sin Markdown, sin viñetas, sin numeración.
- Usa solo los datos proporcionados; no inventes información.

Datos:
CVE: {cveID}
Producto: {vendorProject} {product}
Fecha de incorporación al KEV: {dateAdded}
Plazo CISA: {dueDate}
Uso conocido en ransomware: {knownRansomwareCampaignUse}
Descripción: {shortDescription}
Acción requerida por CISA: {requiredAction}"""


# --- Funciones ---------------------------------------------------------------

def descargar_kev():
    """Descarga el catálogo KEV y lo devuelve como diccionario de Python."""
    peticion = urllib.request.Request(KEV_URL, headers={"User-Agent": "centinela/1.0"})
    with urllib.request.urlopen(peticion, timeout=30) as respuesta:
        return json.load(respuesta)


def cargar_vistos():
    """Devuelve el conjunto de CVEs ya vistos, o None si es la primera ejecución."""
    if not RUTA_VISTOS.exists():
        return None
    return set(json.loads(RUTA_VISTOS.read_text(encoding="utf-8")))


def guardar_vistos(cves):
    """Guarda la lista de CVEs vistos, ordenada, en datos/vistos.json."""
    RUTA_VISTOS.parent.mkdir(exist_ok=True)
    RUTA_VISTOS.write_text(json.dumps(sorted(cves), indent=2), encoding="utf-8")


def detectar_nuevas(vulnerabilidades, vistos):
    """Devuelve las vulnerabilidades que no están en 'vistos', de la más reciente a la más antigua."""
    nuevas = [v for v in vulnerabilidades if v["cveID"] not in vistos]
    return sorted(nuevas, key=lambda v: v["dateAdded"], reverse=True)


def mostrar(vulnerabilidades):
    """Imprime un resumen de una línea por vulnerabilidad."""
    for v in vulnerabilidades:
        print(f"  {v['dateAdded']}  {v['cveID']:<18} {v['vendorProject']} — {v['product']}")


def resumir_con_claude(v):
    """Pide a Claude (claude -p) un resumen de la vulnerabilidad. Devuelve el texto o lanza un error."""
    prompt = PLANTILLA_PROMPT.format(lineas=LINEAS_RESUMEN, max_caracteres=MAX_CARACTERES_POR_LINEA, **v)
    comando = ["claude", "-p", prompt, "--max-turns", "1"]

    # Carpeta neutral: así esta instancia de Claude no carga el CLAUDE.md del repositorio.
    with tempfile.TemporaryDirectory() as carpeta_neutral:
        resultado = subprocess.run(
            comando, cwd=carpeta_neutral, capture_output=True, text=True, timeout=TIEMPO_LIMITE_CLAUDE
        )

    if resultado.returncode != 0:
        raise RuntimeError(f"claude -p terminó con código {resultado.returncode}: {resultado.stderr.strip()}")
    return resultado.stdout.strip()


def validar_resumen(texto):
    """Comprueba las reglas medibles. Devuelve una lista de problemas (vacía si el resumen es válido)."""
    problemas = []
    lineas = texto.splitlines()
    if len(lineas) != LINEAS_RESUMEN:
        problemas.append(f"tiene {len(lineas)} líneas en lugar de {LINEAS_RESUMEN}")
    for numero, linea in enumerate(lineas, start=1):
        if not linea.strip():
            problemas.append(f"la línea {numero} está vacía")
        if len(linea) > MAX_CARACTERES_POR_LINEA:
            problemas.append(f"la línea {numero} tiene {len(linea)} caracteres (máximo {MAX_CARACTERES_POR_LINEA})")
        if linea.lstrip().startswith(("*", "-", "#")) or "**" in linea:
            problemas.append(f"la línea {numero} contiene Markdown")
    return problemas


def guardar_resumenes(resumenes):
    """Agrega los resúmenes validados al archivo Markdown del día en datos/resumenes/."""
    CARPETA_RESUMENES.mkdir(parents=True, exist_ok=True)
    ruta = CARPETA_RESUMENES / f"{date.today().isoformat()}.md"
    if not ruta.exists():
        ruta.write_text(f"# Resúmenes KEV — {date.today().isoformat()}\n", encoding="utf-8")
    with ruta.open("a", encoding="utf-8") as archivo:
        for v, texto in resumenes:
            archivo.write(f"\n## {v['cveID']} — {v['vendorProject']} {v['product']}\n\n")
            archivo.write("  \n".join(texto.splitlines()) + "\n")
    return ruta


# --- Programa principal --------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Detecta vulnerabilidades nuevas en el KEV de CISA.")
    parser.add_argument("--max", type=int, default=5, help="máximo de vulnerabilidades a mostrar (por defecto 5)")
    args = parser.parse_args()

    kev = descargar_kev()
    vulnerabilidades = kev["vulnerabilities"]
    print(f"Catálogo KEV versión {kev['catalogVersion']}: {kev['count']} vulnerabilidades.")

    vistos = cargar_vistos()
    todas = {v["cveID"] for v in vulnerabilidades}

    if vistos is None:
        # Primera ejecución: se crea la línea base para no tratar todo el catálogo como nuevo.
        guardar_vistos(todas)
        print(f"Primera ejecución: línea base creada con {len(todas)} CVEs.")
        print(f"Las {args.max} más recientes, como referencia:")
        mostrar(detectar_nuevas(vulnerabilidades, set())[: args.max])
        return

    nuevas = detectar_nuevas(vulnerabilidades, vistos)
    if not nuevas:
        print("Sin vulnerabilidades nuevas desde la última ejecución.")
        return

    a_procesar = nuevas[: args.max]
    print(f"{len(nuevas)} vulnerabilidades nuevas; se procesan {len(a_procesar)} (máximo {args.max}).")

    resumenes = []
    for v in a_procesar:
        print(f"\n▶ {v['cveID']} — {v['vendorProject']} {v['product']}")
        try:
            texto = resumir_con_claude(v)
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            print(f"  ✗ Error al llamar a Claude: {error}. Queda pendiente.")
            continue

        problemas = validar_resumen(texto)
        if problemas:
            print(f"  ✗ Resumen rechazado: {'; '.join(problemas)}. Queda pendiente.")
            continue

        print("  ✓ Resumen validado:")
        for linea in texto.splitlines():
            print(f"    {linea}")
        resumenes.append((v, texto))

    # Solo se marcan como vistos los CVEs con resumen validado; el resto se reintenta en la próxima ejecución.
    if resumenes:
        ruta = guardar_resumenes(resumenes)
        guardar_vistos(vistos | {v["cveID"] for v, _ in resumenes})
        print(f"\n{len(resumenes)} resúmenes guardados en {ruta.relative_to(Path(__file__).parent)}.")
    pendientes = len(nuevas) - len(resumenes)
    if pendientes:
        print(f"{pendientes} vulnerabilidades quedan pendientes para la próxima ejecución.")


if __name__ == "__main__":
    main()
