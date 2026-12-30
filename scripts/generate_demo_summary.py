"""Renderiza apenas dados de demonstração locais e fictícios, sem acessar a rede."""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEVELS = (("high", "Alta", "#ffbd84"), ("medium", "Média", "#b4a6f4"),
          ("low", "Baixa", "#79ddbe"), ("info", "Informativa", "#91abc1"))


def validate_demo(report: dict) -> tuple[dict, dict]:
    """Valida contagens antes de representar o exemplo; não inclui IPs ou evidências."""
    if report.get("mode") != "synthetic_demo":
        raise ValueError("Somente a demonstração sintética pode gerar o painel público.")
    summary = report["summary"]
    findings = report["findings"]
    expected = {key for key, _, _ in LEVELS}
    counts = Counter(f["severity"] for f in findings)
    if not set(counts).issubset(expected):
        raise ValueError("Prioridade desconhecida.")
    severity = {key: counts[key] for key, _, _ in LEVELS}
    for name in ("hosts_scanned", "hosts_responsive", "open_ports", "packets_analyzed", "findings_total"):
        if type(summary[name]) is not int or summary[name] < 0:
            raise ValueError("Contagem inválida.")
    if summary["hosts_responsive"] > summary["hosts_scanned"]:
        raise ValueError("Hosts responsivos excedem o inventário.")
    if summary["findings_total"] != len(findings) or summary["by_severity"] != severity:
        raise ValueError("Resumo não corresponde à lista de achados.")
    return summary, severity


def render_demo(report: dict) -> str:
    summary, severity = validate_demo(report)
    total = summary["findings_total"]
    total_label = f"{total} achado" if total == 1 else f"{total} achados"
    metrics = (
        ("Hosts no inventário", summary["hosts_scanned"]),
        ("Hosts responsivos", summary["hosts_responsive"]),
        ("Portas abertas", summary["open_ports"]),
        ("Pacotes analisados", summary["packets_analyzed"]),
    )
    parts = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 480" role="img" aria-labelledby="title desc">',
        '<title id="title">Auditoria defensiva de rede — demonstração sintética</title>',
        '<desc id="desc">' + ", ".join(f"{v} {k.lower()}" for k, v in metrics)
        + f"; {total_label} para revisão. "
        + ", ".join(f"{severity[key]} prioridade {label.lower()}" for key,label,_ in LEVELS)
        + ". Não confirma incidentes.</desc>",
        '<rect width="960" height="480" rx="18" fill="#0e1924"/>',
        '<g font-family="system-ui, sans-serif">',
        '<text x="36" y="40" fill="#78dec2" font-size="14" font-weight="700" letter-spacing="2">CIBERSEGURANÇA DEFENSIVA · DADOS FICTÍCIOS</text>',
        '<text x="36" y="80" fill="#f0f8fa" font-size="32" font-weight="750">Painel de auditoria de rede</text>',
        '<text x="36" y="105" fill="#a5bac9" font-size="16">Inventário, comparação com baseline e análise de arquivo local</text>',
    ]
    for index, (label, value) in enumerate(metrics):
        x=36+index*227
        parts.extend([
            f'<rect x="{x}" y="130" width="207" height="92" rx="12" fill="#172c39" stroke="#36525d"/>',
            f'<text x="{x+15}" y="160" fill="#c1d2da" font-size="14">{label}</text>',
            f'<text x="{x+15}" y="199" fill="#effafa" font-size="34" font-weight="750">{value}</text>',
        ])
    parts.extend([
        '<text x="36" y="264" fill="#effafa" font-size="21" font-weight="700">Prioridade de revisão</text>',
        f'<text x="924" y="264" fill="#a5bac9" font-size="16" text-anchor="end">{total_label} no exemplo</text>',
    ])
    for index,(key,label,color) in enumerate(LEVELS):
        y=298+index*37
        width=round(610*severity[key]/max(1,total))
        parts.extend([
            f'<text x="36" y="{y+15}" fill="#dce8ed" font-size="15">{label}</text>',
            f'<rect x="168" y="{y}" width="610" height="18" rx="9" fill="#223745"/>',
            f'<rect x="168" y="{y}" width="{width}" height="18" rx="9" fill="{color}"/>',
            f'<text x="818" y="{y+15}" fill="{color}" font-size="16" font-weight="700">{severity[key]}</text>',
        ])
    parts.extend([
        '<text x="36" y="466" fill="#a5bac9" font-size="13">Sinais para investigação. Não representam invasões confirmadas nem dados de uma rede real.</text>',
        '</g></svg>',
    ])
    return "\n".join(parts)+"\n"


if __name__ == "__main__":
    report = json.loads((ROOT / "docs/exemplo-relatorio.json").read_text(encoding="utf-8"))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Atualizar apenas docs/painel-demo.svg")
    text = render_demo(report)
    if parser.parse_args().write:
        (ROOT / "docs/painel-demo.svg").write_text(text, encoding="utf-8", newline="\n")
    else:
        print(text, end="")
