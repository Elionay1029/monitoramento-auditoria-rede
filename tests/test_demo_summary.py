"""Verificação de documentação e relatórios sintéticos, sem importar Scapy ou scanner."""
from __future__ import annotations

import copy
import csv
import json
import runpy
import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

from rede_audit.report import build_report, write_report

ROOT = Path(__file__).resolve().parents[1]
render = runpy.run_path(str(ROOT / "scripts/generate_demo_summary.py"))["render_demo"]
FIXTURE = json.loads((ROOT / "docs/exemplo-relatorio.json").read_text(encoding="utf-8"))


class DemoSummaryTests(unittest.TestCase):
    def test_committed_svg_is_reproducible_and_accessible(self):
        svg = render(FIXTURE)
        self.assertEqual(svg, (ROOT / "docs/painel-demo.svg").read_text(encoding="utf-8"))
        tree = ET.fromstring(svg)
        self.assertEqual(tree.attrib["role"], "img")
        self.assertIn("dados", svg.lower())
        desc = tree.find("{http://www.w3.org/2000/svg}desc")
        self.assertIsNotNone(desc)
        self.assertIn("5 achados", desc.text)
        self.assertIn("3 prioridade média", desc.text)

    def test_public_svg_omits_hosts_and_raw_evidence(self):
        svg = render(FIXTURE)
        for finding in FIXTURE["findings"]:
            self.assertNotIn(finding["host"], svg)
            self.assertNotIn(finding["evidence"], svg)
        self.assertNotIn("192.168.", svg)
        self.assertNotIn("<script", svg)

    def test_refuse_non_demo_and_inconsistent_counts(self):
        for change in ("mode", "findings_total", "by_severity", "hosts_responsive"):
            report = copy.deepcopy(FIXTURE)
            if change == "mode":
                report["mode"] = "inventory"
            elif change == "by_severity":
                report["summary"][change]["high"] += 1
            else:
                report["summary"][change] += 99
            with self.subTest(change=change), self.assertRaises(ValueError):
                render(report)

    def test_no_findings_is_valid_when_all_counts_are_zero(self):
        report = copy.deepcopy(FIXTURE)
        report["findings"] = []
        report["summary"]["findings_total"] = 0
        report["summary"]["by_severity"] = dict.fromkeys(report["summary"]["by_severity"], 0)
        svg = render(report)
        self.assertIn("0 achados no exemplo", svg)
        self.assertNotIn("NaN", svg)
        ET.fromstring(svg)

    def test_report_outputs_same_count_and_escape_literal_data(self):
        snapshot = {"mode": "synthetic_demo", "network": "192.0.2.0/24",
                    "stats": {"hosts_scanned": 2, "hosts_responsive": 1, "open_ports": 1}}
        finding = {"severity": "medium", "id": "=TESTE", "host": "192.0.2.1",
                   "title": "<texto fictício>", "source": "inventory",
                   "evidence": "<img src=x>", "recommendation": "Revisar literalmente."}
        report = build_report(snapshot, [finding])
        self.assertIn("1 achado", render(report))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            write_report(report, path)
            stored = json.loads((path / "relatorio.json").read_text(encoding="utf-8"))
            markdown = (path / "relatorio.md").read_text(encoding="utf-8")
            html = (path / "relatorio.html").read_text(encoding="utf-8")
            with (path / "alertas.csv").open(encoding="utf-8-sig", newline="") as stream:
                rows = list(csv.DictReader(stream))
            self.assertEqual(stored["summary"]["findings_total"], len(rows))
            self.assertEqual(rows[0]["id"], "'=TESTE")
            self.assertIn("&lt;img src=x&gt;", html)
            self.assertNotIn("<img src=x>", html)
            self.assertIn("&lt;img src=x&gt;", markdown)


if __name__ == "__main__":
    unittest.main()
