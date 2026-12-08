"""Centinela — Nivel 2: enriquecimiento de vulnerabilidades con CVSS (NVD) y EPSS (FIRST).

Las dos APIs son públicas y gratuitas, y no requieren clave.
Un dato que no se puede obtener se devuelve como None ("sin dato"): nunca se inventa ni se reemplaza por cero.
"""

import json
import time
import urllib.error
import urllib.parse
import urllib.request

# --- Configuración ---------------------------------------------------------

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
CABECERAS = {"User-Agent": "centinela/1.0"}
TIEMPO_LIMITE = 30  # segundos por consulta

# NVD sin clave permite 5 consultas cada 30 segundos: una pausa de 6 s entre consultas respeta ese límite.
PAUSA_NVD = 6

# Regla de selección de CVSS acordada: primero v3.1, luego v4.0, luego v3.0.
# Dentro de una misma versión, el puntaje "Primary" (de NVD) antes que el "Secondary" (del fabricante).
PREFERENCIA_VERSIONES = ["cvssMetricV31", "cvssMetricV40", "cvssMetricV30"]
PREFERENCIA_TIPOS = ["Primary", "Secondary"]

_ultima_consulta_nvd = 0.0


# --- Funciones auxiliares --------------------------------------------------

def _consultar_json(url):
    """Hace una consulta GET y devuelve la respuesta convertida desde JSON."""
    peticion = urllib.request.Request(url, headers=CABECERAS)
    with urllib.request.urlopen(peticion, timeout=TIEMPO_LIMITE) as respuesta:
        return json.load(respuesta)


def _esperar_turno_nvd():
    """Espera lo necesario para no superar el límite de consultas de NVD."""
    global _ultima_consulta_nvd
    espera = PAUSA_NVD - (time.monotonic() - _ultima_consulta_nvd)
    if espera > 0:
        time.sleep(espera)
    _ultima_consulta_nvd = time.monotonic()


# --- CVSS ------------------------------------------------------------------

def elegir_cvss(metricas):
    """Aplica la regla de selección sobre el bloque 'metrics' de NVD.

    Devuelve un diccionario con puntaje, severidad, versión, vector, fuente y tipo, o None si no hay CVSS.
    """
    for clave_version in PREFERENCIA_VERSIONES:
        candidatos = metricas.get(clave_version, [])
        for tipo in PREFERENCIA_TIPOS:
            for metrica in candidatos:
                if metrica.get("type") == tipo:
                    datos = metrica["cvssData"]
                    return {
                        "puntaje": datos["baseScore"],
                        "severidad": datos["baseSeverity"],
                        "version": datos["version"],
                        "vector": datos["vectorString"],
                        "fuente": metrica["source"],
                        "tipo": tipo,
                    }
    return None


def obtener_cvss(cve_id):
    """Consulta NVD y devuelve (cvss, error): el CVSS elegido o None, y el motivo si no se pudo obtener."""
    _esperar_turno_nvd()
    url = f"{NVD_URL}?{urllib.parse.urlencode({'cveId': cve_id})}"
    try:
        respuesta = _consultar_json(url)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
        return None, f"NVD no respondió correctamente: {error}"

    vulnerabilidades = respuesta.get("vulnerabilities", [])
    if not vulnerabilidades:
        return None, "NVD no tiene registro de este CVE"

    cvss = elegir_cvss(vulnerabilidades[0]["cve"].get("metrics", {}))
    if cvss is None:
        return None, "NVD aún no tiene puntaje CVSS para este CVE"
    return cvss, None


# --- EPSS ------------------------------------------------------------------

def obtener_epss(cve_ids):
    """Consulta FIRST para varios CVEs en una sola llamada.

    Devuelve (resultados, error). 'resultados' es un diccionario {cve_id: {probabilidad, percentil, fecha}};
    los CVEs sin puntaje EPSS no aparecen en él.
    """
    if not cve_ids:
        return {}, None
    url = f"{EPSS_URL}?{urllib.parse.urlencode({'cve': ','.join(cve_ids)})}"
    try:
        respuesta = _consultar_json(url)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
        return {}, f"FIRST no respondió correctamente: {error}"

    resultados = {}
    for fila in respuesta.get("data", []):
        # FIRST devuelve los números como texto ("0.324360000"): se convierten a número para poder compararlos.
        resultados[fila["cve"]] = {
            "probabilidad": float(fila["epss"]),
            "percentil": float(fila["percentile"]),
            "fecha": fila["date"],
        }
    return resultados, None


# --- Función principal del módulo -----------------------------------------

def enriquecer(vulnerabilidades):
    """Agrega CVSS y EPSS a cada vulnerabilidad del KEV.

    Devuelve una lista de diccionarios: {"kev": datos originales, "cvss": ..., "epss": ..., "avisos": [...]}.
    """
    epss_por_cve, error_epss = obtener_epss([v["cveID"] for v in vulnerabilidades])

    enriquecidas = []
    for v in vulnerabilidades:
        avisos = []
        cvss, error_cvss = obtener_cvss(v["cveID"])
        if error_cvss:
            avisos.append(error_cvss)

        epss = epss_por_cve.get(v["cveID"])
        if error_epss:
            avisos.append(error_epss)
        elif epss is None:
            avisos.append("FIRST aún no tiene puntaje EPSS para este CVE")

        enriquecidas.append({"kev": v, "cvss": cvss, "epss": epss, "avisos": avisos})
    return enriquecidas
