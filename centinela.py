"""Centinela — detección de vulnerabilidades nuevas en el catálogo KEV de CISA,
enriquecimiento con CVSS y EPSS, y findings GRC en JSON redactados con Claude (claude -p).

Uso:
    python3 centinela.py            # procesa hasta 5 vulnerabilidades nuevas
    python3 centinela.py --max 10   # cambia el máximo a procesar
"""

import argparse
import json
import subprocess
import urllib.request
from pathlib import Path

import findings
from enriquecimiento import enriquecer

# --- Configuración ---------------------------------------------------------

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
RUTA_VISTOS = Path(__file__).parent / "datos" / "vistos.json"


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


# --- Programa principal --------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Detecta vulnerabilidades nuevas en el KEV de CISA.")
    parser.add_argument("--max", type=int, default=5, help="máximo de vulnerabilidades a procesar (por defecto 5)")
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
    print("Consultando CVSS (NVD) y EPSS (FIRST)...")

    completados = set()
    costo_total = 0.0
    for enriquecida in enriquecer(a_procesar):
        kev = enriquecida["kev"]
        print(f"\n▶ {kev['cveID']} — {kev['vendorProject']} {kev['product']}")
        for aviso in enriquecida["avisos"]:
            print(f"  ⚠ {aviso}")

        nivel, justificacion = findings.calcular_riesgo(
            enriquecida["cvss"], enriquecida["epss"], kev["knownRansomwareCampaignUse"]
        )
        print(f"  Riesgo: {nivel} — {justificacion}")

        try:
            textos, costo = findings.redactar_con_claude(kev, nivel, justificacion)
        except (RuntimeError, subprocess.TimeoutExpired, json.JSONDecodeError) as error:
            print(f"  ✗ Error al redactar con Claude: {error}. Queda pendiente.")
            continue
        costo_total += costo

        finding = findings.armar_finding(enriquecida, nivel, justificacion, textos)
        problemas = findings.validar_finding(finding)
        if problemas:
            print(f"  ✗ Finding rechazado por el esquema: {'; '.join(problemas)}. Queda pendiente.")
            continue

        ruta = findings.guardar_finding(finding)
        print(f"  ✓ {finding['titulo']}")
        print(f"    Guardado en {ruta.relative_to(Path(__file__).parent)}")
        completados.add(kev["cveID"])

    # Solo se marcan como vistos los CVEs con finding validado; el resto se reintenta en la próxima ejecución.
    if completados:
        guardar_vistos(vistos | completados)
    print(f"\n{len(completados)} findings generados. Consumo equivalente de Claude: US$ {costo_total:.3f}.")
    pendientes = len(nuevas) - len(completados)
    if pendientes:
        print(f"{pendientes} vulnerabilidades quedan pendientes para la próxima ejecución.")

if __name__ == "__main__":
    main()
