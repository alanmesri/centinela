"""Centinela — Nivel 3: genera el informe web (sitio/index.html) a partir de los findings.

La página es estática: sin JavaScript ni recursos externos. Todo el texto de los findings se escapa
con html.escape(), de modo que un contenido malicioso se muestre como texto y nunca se ejecute (defensa contra XSS).

Uso:
    python3 generar_informe.py
"""

import json
from datetime import date, datetime, timezone
from html import escape
from pathlib import Path

RAIZ = Path(__file__).parent
CARPETA_FINDINGS = RAIZ / "datos" / "findings"
CARPETA_SITIO = RAIZ / "sitio"
URL_REPO = "https://github.com/alanmesri/centinela"

ORDEN_RIESGO = {"Crítico": 0, "Alto": 1, "Medio": 2}
CLASE_RIESGO = {"Crítico": "critico", "Alto": "alto", "Medio": "medio"}

ESTILOS = """
:root { --fondo:#f6f7f9; --texto:#1d2330; --suave:#5b6475; --borde:#dfe3ea; --tarjeta:#ffffff;
        --critico:#b42318; --alto:#c4540a; --medio:#8a6d00; --vencido:#fdecea; }
* { box-sizing: border-box; }
body { margin:0; font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; background:var(--fondo);
       color:var(--texto); line-height:1.5; }
main { max-width:1100px; margin:0 auto; padding:32px 20px 48px; }
h1 { margin:0 0 4px; font-size:1.8rem; }
.sub { color:var(--suave); margin:0 0 24px; }
.contadores { display:grid; grid-template-columns:repeat(auto-fit, minmax(160px, 1fr)); gap:12px; margin-bottom:28px; }
.contador { background:var(--tarjeta); border:1px solid var(--borde); border-radius:10px; padding:14px 16px; }
.contador .num { font-size:1.9rem; font-weight:700; }
.contador .etq { color:var(--suave); font-size:.9rem; }
.contador.critico .num { color:var(--critico); } .contador.alto .num { color:var(--alto); }
.contador.vencido .num { color:var(--critico); }
table { width:100%; border-collapse:collapse; background:var(--tarjeta); border:1px solid var(--borde);
        border-radius:10px; overflow:hidden; font-size:.95rem; }
th, td { text-align:left; padding:10px 12px; border-bottom:1px solid var(--borde); vertical-align:top; }
th { background:#eef1f5; font-size:.85rem; text-transform:uppercase; letter-spacing:.03em; color:var(--suave); }
tr.vencido td { background:var(--vencido); }
.riesgo { display:inline-block; padding:2px 10px; border-radius:999px; font-weight:600; font-size:.85rem; color:#fff; }
.riesgo.critico { background:var(--critico); } .riesgo.alto { background:var(--alto); } .riesgo.medio { background:var(--medio); }
.marca-vencido { color:var(--critico); font-weight:600; font-size:.85rem; }
code { font-size:.85em; }
h2 { margin:36px 0 12px; font-size:1.3rem; }
details { background:var(--tarjeta); border:1px solid var(--borde); border-radius:10px; padding:12px 16px; margin-bottom:10px; }
summary { cursor:pointer; font-weight:600; }
details h3 { font-size:1rem; margin:16px 0 4px; }
details p, details ul { margin:4px 0; }
footer { margin-top:36px; color:var(--suave); font-size:.85rem; }
a { color:#1a56db; }
"""


def cargar_findings():
    """Lee los findings y los ordena por nivel de riesgo y luego por plazo de remediación."""
    findings = [json.loads(ruta.read_text(encoding="utf-8")) for ruta in CARPETA_FINDINGS.glob("*.json")]
    return sorted(findings, key=lambda f: (ORDEN_RIESGO.get(f["nivel_riesgo"], 9), f["plazo_remediacion"], f["cve"]))


def esta_vencido(f, hoy):
    return f["plazo_remediacion"] < hoy.isoformat()


def contadores(findings, hoy):
    datos = [
        ("", len(findings), "Findings en total"),
        ("critico", sum(f["nivel_riesgo"] == "Crítico" for f in findings), "Críticos"),
        ("alto", sum(f["nivel_riesgo"] == "Alto" for f in findings), "Altos"),
        ("vencido", sum(esta_vencido(f, hoy) for f in findings), "Con plazo vencido"),
    ]
    return "\n".join(
        f'<div class="contador {clase}"><div class="num">{numero}</div><div class="etq">{etiqueta}</div></div>'
        for clase, numero, etiqueta in datos
    )


def fila_tabla(f, hoy):
    e = escape
    vencido = esta_vencido(f, hoy)
    cvss = f["datos_fuente"]["cvss"]
    epss = f["datos_fuente"]["epss"]
    texto_cvss = f"{cvss['puntaje']} <small>(v{e(str(cvss['version']))})</small>" if cvss else "sin dato"
    texto_epss = f"{epss['probabilidad']:.1%}" if epss else "sin dato"
    marca = ' <span class="marca-vencido">vencido</span>' if vencido else ""
    return f"""<tr class="{'vencido' if vencido else ''}">
  <td><span class="riesgo {CLASE_RIESGO.get(f['nivel_riesgo'], '')}">{e(f['nivel_riesgo'])}</span></td>
  <td><a href="#{e(f['cve'])}"><code>{e(f['cve'])}</code></a></td>
  <td>{e(f['producto'])}</td>
  <td>{e(f['titulo'])}</td>
  <td>{texto_cvss}</td>
  <td>{texto_epss}</td>
  <td>{e(f['plazo_remediacion'])}{marca}</td>
</tr>"""


def detalle(f):
    e = escape
    referencias = "".join(f'<li><a href="{e(url)}" rel="noopener noreferrer">{e(url)}</a></li>' for url in f["referencias"])
    avisos = "".join(f"<li>⚠️ {e(a)}</li>" for a in f["datos_fuente"]["avisos"])
    return f"""<details id="{e(f['cve'])}">
  <summary>{e(f['cve'])} — {e(f['titulo'])}</summary>
  <h3>Justificación del riesgo</h3><p>{e(f['justificacion_riesgo'])}</p>
  <h3>Descripción</h3><p>{e(f['descripcion'])}</p>
  <h3>Impacto</h3><p>{e(f['impacto'])}</p>
  <h3>Recomendación</h3><p>{e(f['recomendacion'])}</p>
  {f'<h3>Avisos</h3><ul>{avisos}</ul>' if avisos else ''}
  <h3>Referencias</h3><ul>{referencias}</ul>
  <p><small>Generado el {e(f['generado']['fecha'])} · textos redactados con {e(f['generado']['modelo'])} ·
  <a href="{URL_REPO}/blob/main/datos/findings/{e(f['cve'])}.json">ver JSON</a></small></p>
</details>"""


def generar_html(findings, hoy):
    generado = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    filas = "\n".join(fila_tabla(f, hoy) for f in findings)
    detalles = "\n".join(detalle(f) for f in findings)
    return f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Centinela — Informe de vulnerabilidades</title>
<style>{ESTILOS}</style>
</head>
<body>
<main>
  <h1>Centinela — Informe de vulnerabilidades</h1>
  <p class="sub">Vulnerabilidades del catálogo KEV de CISA con explotación activa confirmada, enriquecidas con CVSS (NVD)
  y EPSS (FIRST). Nivel de riesgo calculado por metodología fija; textos redactados con IA.</p>

  <section class="contadores">
{contadores(findings, hoy)}
  </section>

  <table>
    <thead><tr><th>Riesgo</th><th>CVE</th><th>Producto</th><th>Finding</th><th>CVSS</th><th>EPSS</th><th>Plazo</th></tr></thead>
    <tbody>
{filas}
    </tbody>
  </table>

  <h2>Detalle de los findings</h2>
{detalles}

  <footer>
    Actualizado: {generado} · <a href="{URL_REPO}">Repositorio</a> ·
    <a href="{URL_REPO}/issues?q=label%3Acentinela">Issues de findings críticos</a><br>
    Metodología: Crítico si CVSS ≥ 9.0, EPSS ≥ 10 % o uso conocido en ransomware; Alto si CVSS ≥ 7.0 o EPSS ≥ 1 %; Medio en otro caso.
  </footer>
</main>
</body>
</html>
"""


def main():
    hoy = date.today()
    findings = cargar_findings()
    CARPETA_SITIO.mkdir(exist_ok=True)
    ruta = CARPETA_SITIO / "index.html"
    ruta.write_text(generar_html(findings, hoy), encoding="utf-8")
    print(f"Informe generado en {ruta.relative_to(RAIZ)} con {len(findings)} findings.")


if __name__ == "__main__":
    main()
