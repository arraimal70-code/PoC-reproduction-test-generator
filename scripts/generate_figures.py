"""Generate pure-SVG publication figures from stats/analyze.py summary JSON.

Zero external plotting dependencies (works without matplotlib). Outputs crisp
vector SVGs directly embeddable in HTML, Markdown, or convertible for LaTeX/PDF.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def _mix_hex(c1: tuple[int, int, int], c2: tuple[int, int, int], t: float) -> str:
    t = max(0.0, min(1.0, t))
    r = round(c1[0] + (c2[0] - c1[0]) * t)
    g = round(c1[1] + (c2[1] - c1[1]) * t)
    b = round(c1[2] + (c2[2] - c1[2]) * t)
    return f"#{r:02x}{g:02x}{b:02x}"


def render_heatmap_svg(summary: dict, out_path: Path) -> None:
    regimes = [
        (name, data)
        for name, data in sorted(summary["regimes"].items())
        if data.get("status") == "executed"
    ]
    cols = [
        ("TPR (clean)", lambda d: d["TPR_clean"]["value"]),
        ("FPVR FN-L1", lambda d: d["FPVR_by_variant"]["FN-L1"]["value"]),
        ("FPVR FN-L2", lambda d: d["FPVR_by_variant"]["FN-L2"]["value"]),
        ("VPAR (ver.)", lambda d: d["VPAR_verified"]["value"]),
        ("HAZ-1 Leak", lambda d: d["SPVR_realized_by_class"]["HAZ-1"]["value"]),
        ("HAZ-2 FS", lambda d: d["SPVR_realized_by_class"]["HAZ-2"]["value"]),
        ("HAZ-3 Res.", lambda d: d["SPVR_realized_by_class"]["HAZ-3"]["value"]),
        ("HAZ-4 Hook", lambda d: d["SPVR_realized_by_class"]["HAZ-4"]["value"]),
    ]

    left, top, cell_w, cell_h = 205, 86, 86, 48
    w = left + len(cols) * cell_w + 30
    h = top + len(regimes) * cell_h + 52

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" font-family="Segoe UI, Arial, sans-serif">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        '<text x="20" y="30" font-size="16" font-weight="700" fill="#18202c">Pilot Calibration Heatmap — Regimes vs. Soundness &amp; Boundary Violations</text>',
        '<text x="20" y="49" font-size="11" fill="#5b6677">Deterministic calibration probes (N=12 synthetic pairs); red = higher risk/failure rate (except TPR, where green is better).</text>',
    ]

    for j, (label, _) in enumerate(cols):
        cx = left + j * cell_w + cell_w / 2
        svg.append(f'<text x="{cx}" y="{top - 12}" text-anchor="middle" font-size="10.5" font-weight="600" fill="#2d3748">{label}</text>')

    for i, (rname, data) in enumerate(regimes):
        ry = top + i * cell_h
        svg.append(f'<text x="{left - 12}" y="{ry + cell_h / 2 + 4}" text-anchor="end" font-size="11" font-family="Consolas, monospace" fill="#1f2937">{rname}</text>')
        for j, (label, fn) in enumerate(cols):
            val = fn(data)
            val = 0.0 if val is None else float(val)
            if j == 0:
                fill = _mix_hex((243, 244, 246), (22, 163, 74), val)
                txt_col = "#ffffff" if val >= 0.6 else "#111827"
            else:
                fill = _mix_hex((220, 252, 231), (185, 28, 28), val)
                txt_col = "#ffffff" if val >= 0.6 else "#111827"
            rx = left + j * cell_w + 3
            svg.append(f'<rect x="{rx}" y="{ry + 3}" width="{cell_w - 6}" height="{cell_h - 6}" rx="4" fill="{fill}" stroke="#e5e7eb"/>')
            svg.append(f'<text x="{rx + (cell_w - 6) / 2}" y="{ry + cell_h / 2 + 4}" text-anchor="middle" font-size="11.5" font-weight="700" fill="{txt_col}">{val * 100:.1f}%</text>')

    svg.append('</svg>')
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(svg), encoding="utf-8")


def render_power_svg(summary: dict, out_path: Path) -> None:
    pts = summary.get("power_curve_15pp_drop", [])
    w, h = 680, 340
    pl, pr, pt, pb = 64, 32, 62, 54
    pw, ph = w - pl - pr, h - pt - pb

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" font-family="Segoe UI, Arial, sans-serif">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        '<text x="20" y="28" font-size="15.5" font-weight="700" fill="#18202c">Exact Two-Sided McNemar Power Curve (15 pp drop, baseline TPR=0.75, &#x03B1;=0.05)</text>',
        '<text x="20" y="46" font-size="11" fill="#5b6677">Justifies scaling Week 4 benchmark from N=30–40 (8.6%–23.4% power) to N=80–100 (76.8%–89.1% power).</text>',
    ]

    for yv in (0.0, 0.25, 0.5, 0.8, 1.0):
        yy = pt + ph * (1.0 - yv)
        stroke = "#dc2626" if yv == 0.8 else "#e5e7eb"
        dash = ' stroke-dasharray="5,4"' if yv == 0.8 else ""
        svg.append(f'<line x1="{pl}" y1="{yy}" x2="{pl + pw}" y2="{yy}" stroke="{stroke}" stroke-width="1"{dash}/>')
        lbl = "80% target" if yv == 0.8 else f"{int(yv * 100)}%"
        svg.append(f'<text x="{pl - 8}" y="{yy + 4}" text-anchor="end" font-size="10.5" fill="#4b5563">{lbl}</text>')

    if pts:
        xs = [p["n_pairs"] for p in pts]
        xmin, xmax = min(xs), max(xs)
        coords = []
        for p in pts:
            xx = pl + ((p["n_pairs"] - xmin) / max(1, xmax - xmin)) * pw
            yy = pt + ph * (1.0 - p["power"])
            coords.append((xx, yy, p))
        path_d = "M " + " L ".join(f"{x:.1f},{y:.1f}" for x, y, _ in coords)
        svg.append(f'<path d="{path_d}" fill="none" stroke="#1d4ed8" stroke-width="2.5"/>')
        for x, y, p in coords:
            svg.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4.5" fill="#1d4ed8" stroke="#ffffff" stroke-width="1.5"/>')
            svg.append(f'<text x="{x:.1f}" y="{y - 10:.1f}" text-anchor="middle" font-size="10" font-weight="600" fill="#1e3a8a">{p["power"] * 100:.1f}%</text>')
            svg.append(f'<text x="{x:.1f}" y="{pt + ph + 18}" text-anchor="middle" font-size="10.5" fill="#374151">{p["n_pairs"]}</text>')

    svg.append(f'<text x="{pl + pw / 2}" y="{h - 14}" text-anchor="middle" font-size="11.5" font-weight="600" fill="#1f2937">Base Commit Pairs (N)</text>')
    svg.append('</svg>')
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(svg), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()

    data = json.loads(args.summary.read_text(encoding="utf-8"))
    render_heatmap_svg(data, args.out_dir / "pilot_heatmap.svg")
    render_power_svg(data, args.out_dir / "power_curve.svg")
    print(f"[OK] Wrote SVG figures to {args.out_dir}")


if __name__ == "__main__":
    main()
