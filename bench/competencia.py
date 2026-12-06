"""Rotar vs. la competencia: tabla + gráfico listo para la slide.

Lee las corridas medidas de bench/results.json (python -m bench.run) y las cruza con
datos publicados de la industria. Lo medido y lo publicado se rotulan por separado.

    python -m bench.competencia            # imprime la tabla y escribe bench/competencia.png/.svg

Qué estrategia emula cada fila (se emula la ESTRATEGIA, no el producto):
- "GitGuardian (revocar en un clic)" = su flujo publicado: botón Revoke que invalida el secreto al
  instante, PR con sugerencias y cambio del valor en el vault. Revoca ANTES de que la app tenga la clave
  nueva, así que la app queda caída hasta que una persona termina el cambio (estrategia revocar_primero).
- "Cambio en el lugar" = cambiar la clave del mismo usuario y después la config (rotación "single user"
  de AWS, roles estáticos de Vault, scripts y runbooks).
- "AWS usuarios alternados" = la rotación sin caída de AWS Secrets Manager; según su documentación,
  después de rotar las dos credenciales siguen válidas: la filtrada no muere.
"""
from __future__ import annotations

import json
import statistics
from pathlib import Path

HERE = Path(__file__).parent
NOMBRES = {"revocar_primero": "GitGuardian\n(revocar en un clic)",
           "cambio_en_lugar": "Cambio en el lugar\n(AWS single user, Vault, script)",
           "aws_usuarios_alternados": "AWS Secrets Manager\n(usuarios alternados)",
           "rotar": "Rotar"}
ORDEN = ["revocar_primero", "cambio_en_lugar", "aws_usuarios_alternados", "rotar"]

# Tiempo hasta que la clave filtrada deja de servir (segundos).
DIA = 86_400
VENTANA = [
    ("Proceso manual típico\n(promedio de la industria)", 27 * DIA, "publicado: GitGuardian y CyberArk 2024"),
    ("Rotación programada\n(Vault / AWS, calendario mensual)", 30 * DIA, "supuesto: rotación cada 30 días"),
    ("Rotar\n(rotar watch, commit → clave muerta)", 1.2, "medido: 6-dic-2026"),
]

ACENTO, GRIS, TEXTO, TEXTO_2, GRILLA = "#257de0", "#c4c4c4", "#191919", "#666666", "#e6e6e6"


def medianas(path: Path = HERE / "results.json") -> dict[str, dict]:
    filas = json.loads(path.read_text())
    out = {}
    for est in ORDEN:
        corridas = [f for f in filas if f["estrategia"] == est]
        if not corridas:
            raise SystemExit(f"Falta {est} en {path}: corre python -m bench.run --estrategia todas")
        out[est] = {k: statistics.median(c[k] for c in corridas)
                    for k in ("tasa_error_pct", "caida_s", "pasos_humanos")}
        expo = [c["exposicion_s"] for c in corridas if c.get("exposicion_s") is not None]
        out[est]["exposicion_s"] = statistics.median(expo) if expo else None   # None = la clave siguió viva
        out[est]["viva"] = sum(1 for c in corridas if c.get("clave_filtrada_viva_al_final")) 
        out[est]["corridas"] = len(corridas)
    return out


def tabla(m: dict[str, dict]) -> str:
    lin = ["| Estrategia | Compras fallidas | Segundos de caída | ¿Mata la clave filtrada? | Pasos humanos | Corridas |",
           "| --- | --- | --- | --- | --- | --- |"]
    for est in ORDEN:
        r = m[est]
        mata = f"Sí, en {r['exposicion_s']:.2f} s" if r["exposicion_s"] is not None else f"No: sigue viva ({r['viva']}/{r['corridas']})"
        lin.append(f"| {NOMBRES[est].splitlines()[0]} | {r['tasa_error_pct']:.1f}% | {r['caida_s']:.1f} s | "
                   f"{mata} | {r['pasos_humanos']:.0f} | {r['corridas']} |")
    return "\n".join(lin)


def _fmt_tiempo(s: float) -> str:
    return f"{s / DIA:.0f} días" if s >= DIA else f"{s:.1f} s"


def grafico(m: dict[str, dict], salida: Path = HERE / "competencia") -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib import font_manager

    if any("Inter" in f.name for f in font_manager.fontManager.ttflist):
        plt.rcParams["font.family"] = "Inter"
    plt.rcParams.update({"axes.edgecolor": GRILLA, "axes.labelcolor": TEXTO_2,
                         "xtick.color": TEXTO_2, "ytick.color": TEXTO, "font.size": 13})

    fig, axes = plt.subplots(1, 3, figsize=(19.2, 8.0), dpi=100,
                             gridspec_kw={"width_ratios": [1, 1, 1.1], "wspace": 0.75})
    fig.patch.set_facecolor("white")

    paneles = [
        ("Compras que fallaron durante la rotación", [m[e]["tasa_error_pct"] for e in ORDEN],
         [NOMBRES[e] for e in ORDEN], lambda v: f"{v:.0f}%", False),
        ("Segundos con la app caída", [m[e]["caida_s"] for e in ORDEN],
         [NOMBRES[e] for e in ORDEN], lambda v: f"{v:.1f} s".replace(".", ",") if v else "0 s", False),
        ("¿La clave filtrada deja de servir?", [m[e]["exposicion_s"] for e in ORDEN],
         [NOMBRES[e] for e in ORDEN], None, "expo"),
    ]
    for ax, (titulo, valores, etiquetas, fmt, log) in zip(axes, paneles):
        colores = [ACENTO if et.startswith("Rotar") else GRIS for et in etiquetas]
        y = range(len(valores))
        if log == "expo":   # None = la clave siguió viva: barra hasta el borde, con trama
            tope = 1.2
            largos = [tope if v is None else v for v in valores]
            bars = ax.barh(list(y), largos, color=colores, height=0.55, edgecolor="white", linewidth=2)
            for b, v in zip(bars, valores):
                if v is None:
                    b.set_hatch("///"); b.set_edgecolor("#8a8a8a"); b.set_facecolor("#ececec")
            ax.set_yticks(list(y), etiquetas)
            for lbl in ax.get_yticklabels():
                if lbl.get_text().startswith("Rotar"):
                    lbl.set_fontweight("bold")
            ax.invert_yaxis()
            ax.set_title(titulo, loc="left", fontsize=15, fontweight="bold", color=TEXTO, pad=14)
            ax.spines[["top", "right", "left"]].set_visible(False)
            ax.tick_params(axis="y", length=0)
            ax.grid(axis="x", color=GRILLA, linewidth=1); ax.set_axisbelow(True)
            ax.set_xlim(0, tope * 1.55)
            ax.set_xticks([0, 0.5, 1.0], ["0 s", "0,5 s", "1 s"])
            for yi, v in zip(y, valores):
                txt = "No: sigue viva" if v is None else f"Sí, en {v:.2f} s".replace(".", ",")
                ax.text(largos[yi] + 0.04, yi, txt, va="center", ha="left", fontsize=14, color=TEXTO,
                        fontweight="bold" if etiquetas[yi].startswith("Rotar") or v is None else "normal")
            continue
        ax.barh(list(y), [max(v, 1e-9) for v in valores], color=colores, height=0.55,
                edgecolor="white", linewidth=2)
        ax.set_yticks(list(y), etiquetas)
        for lbl in ax.get_yticklabels():
            if lbl.get_text().startswith("Rotar"):
                lbl.set_fontweight("bold")
        ax.invert_yaxis()
        ax.set_title(titulo, loc="left", fontsize=15, fontweight="bold", color=TEXTO, pad=14, wrap=True)
        ax.spines[["top", "right", "left"]].set_visible(False)
        ax.tick_params(axis="y", length=0)
        ax.grid(axis="x", color=GRILLA, linewidth=1)
        ax.set_axisbelow(True)
        if log:
            ax.set_xscale("log")
            ax.minorticks_off()
            ax.set_xlim(0.5, max(valores) * 8)
            ax.set_xticks([1, 60, 3600, DIA, 30 * DIA], ["1 s", "1 min", "1 h", "1 día", "30 días"])
        else:
            ax.set_xlim(0, max(valores) * 1.3 or 1)
        for yi, v in zip(y, valores):
            x = v if v > 0 else 0
            ax.text(x * (1.25 if log else 1) + (0 if log else max(valores) * 0.03), yi, fmt(v),
                    va="center", ha="left", fontsize=14, color=TEXTO,
                    fontweight="bold" if etiquetas[yi].startswith("Rotar") else "normal")

    fig.suptitle("Rotar es el único que no bota la app y además mata la clave filtrada", x=0.06, ha="left", y=0.99,
                 fontsize=22, fontweight="bold", color=TEXTO)
    fig.text(0.06, 0.02,
             "Medido con 40 peticiones/s de tráfico real contra Postgres 16, mediana de 3 corridas por estrategia. "
             "Se emula la estrategia de cada uno, no su producto. GitGuardian: revocar en un clic y luego una persona pone la clave nueva (asume 30 s).\n"
             "AWS usuarios alternados: según la documentación de AWS, tras rotar ambas credenciales siguen válidas; "
             "se emuló en su mejor caso (rotando en el instante de la detección). La clave filtrada siguió viva en 3/3 corridas.",
             fontsize=11, color=TEXTO_2, ha="left", va="bottom")
    fig.subplots_adjust(left=0.16, right=0.97, top=0.84, bottom=0.17)
    fig.savefig(salida.with_suffix(".png"), facecolor="white")
    fig.savefig(salida.with_suffix(".svg"), facecolor="white")


if __name__ == "__main__":
    m = medianas()
    print(tabla(m))
    grafico(m)
    print(f"\nGráfico: {HERE / 'competencia.png'} y .svg")
