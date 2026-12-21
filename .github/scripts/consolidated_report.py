"""Une los hallazgos de Sonar, Trivy y Gitleaks en un solo archivo Markdown.

Uso: consolidated_report.py <carpeta-con-resultados> <salida.md>
"""
import html
import json
import os
import sys
from collections import Counter
from pathlib import Path

SEVERITIES = ["Critica", "Alta", "Media", "Baja", "Info", "Sin severidad"]
SEVERITY_MAP = {
    "BLOCKER": "Critica", "CRITICAL": "Critica", "HIGH": "Alta",
    "MEDIUM": "Media", "LOW": "Baja", "INFO": "Info",
}


def finding(severity, kind, rule, location, detail):
    return {
        "severity": SEVERITY_MAP.get(severity, "Sin severidad"),
        "kind": kind, "rule": rule, "location": location, "detail": detail,
    }


def place(path, line):
    return f"{path}:{line}" if line else path


def read_sonar(data):
    prefix = data["project"] + ":"
    for issue in data["issues"]:
        impact = next((i["severity"] for i in issue.get("impacts", [])
                       if i["softwareQuality"] == "SECURITY"), None)
        yield finding(impact, "Codigo", issue["rule"],
                      place(issue["component"].removeprefix(prefix), issue.get("line")),
                      issue["message"])
    for spot in data["hotspots"]:
        yield finding(spot["vulnerabilityProbability"], "Hotspot (por revisar)",
                      spot.get("ruleKey") or spot["securityCategory"],
                      place(spot["component"].removeprefix(prefix), spot.get("line")),
                      spot["message"])


def read_trivy(data):
    for result in data.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            fixed = vuln.get("FixedVersion") or "sin correccion"
            yield finding(vuln["Severity"], "Dependencia", vuln["VulnerabilityID"],
                          f"{vuln['PkgName']} {vuln['InstalledVersion']}",
                          f"{vuln.get('Title', '')} (corregido en: {fixed})")
        for secret in result.get("Secrets") or []:
            yield finding(secret["Severity"], "Secreto", secret["RuleID"],
                          place(result["Target"], secret.get("StartLine")), secret["Title"])


def read_gitleaks(data):
    for run in data["runs"]:
        for result in run.get("results") or []:
            where = result["locations"][0]["physicalLocation"]
            commit = result.get("partialFingerprints", {}).get("commitSha", "")[:7]
            yield finding(None, "Secreto", result["ruleId"],
                          place(where["artifactLocation"]["uri"], where["region"]["startLine"]),
                          f"Detectado en el commit {commit}")


TOOLS = [
    ("Sonar", "sonar.json", read_sonar),
    ("Trivy", "trivy.json", read_trivy),
    ("Gitleaks", "gitleaks.sarif", read_gitleaks),
]


def row(cells):
    clean = (html.escape(" ".join(str(c).split()), quote=False).replace("|", "\\|") for c in cells)
    return "| " + " | ".join(clean) + " |"


def table(header, rows):
    return [row(header), row(["---"] * len(header)), *map(row, rows), ""]


def main():
    source, output = Path(sys.argv[1]), Path(sys.argv[2])
    results = {}
    for tool, filename, reader in TOOLS:
        matches = list(source.rglob(filename))
        # None = la herramienta no entrego resultados; no equivale a cero hallazgos.
        results[tool] = None
        if matches:
            data = json.loads(matches[0].read_text(encoding="utf-8"))
            results[tool] = sorted(
                reader(data), key=lambda f: (SEVERITIES.index(f["severity"]), f["kind"], f["location"]))

    env = os.environ.get
    lines = [
        "# Reporte consolidado de vulnerabilidades", "",
        f"- Repositorio: {env('GITHUB_REPOSITORY', 'local')}",
        f"- Referencia: {env('GITHUB_REF_NAME', 'local')}",
        f"- Commit: {env('REPORT_SHA') or env('GITHUB_SHA', 'local')}",
        f"- Evento: {env('GITHUB_EVENT_NAME', 'local')}", "",
        "## Resumen", "",
    ]
    summary = []
    for tool, found in results.items():
        if found is None:
            summary.append([tool, *["-"] * len(SEVERITIES), "Sin datos"])
        else:
            count = Counter(f["severity"] for f in found)
            summary.append([tool, *(count[s] for s in SEVERITIES), len(found)])
    lines += table(["Herramienta", *SEVERITIES, "Total"], summary)
    lines += [
        "- **Sin datos**: la herramienta no entrego resultados; revisar su job.",
        "- Un mismo secreto puede aparecer en varias herramientas; no se eliminan duplicados.",
        "- Gitleaks no asigna severidad. En push y pull request solo revisa los commits del "
        "evento; con ejecucion manual revisa todo el historial.",
        "- Sonar incluye solo hallazgos de seguridad, no los de mantenibilidad o fiabilidad.", "",
    ]
    for tool, found in results.items():
        lines += [f"## {tool}", ""]
        if found is None:
            lines += ["Sin datos.", ""]
        elif not found:
            lines += ["Sin hallazgos.", ""]
        else:
            lines += table(["Severidad", "Tipo", "Regla / CVE", "Ubicacion", "Detalle"],
                           [[f[k] for k in ("severity", "kind", "rule", "location", "detail")]
                            for f in found])

    output.write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    main()
