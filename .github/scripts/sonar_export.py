"""Descarga los hallazgos de seguridad de Sonar tras el analisis.

Uso: sonar_export.py <report-task.txt> <salida.json>
Variables: SONAR_TOKEN y, segun el evento, SONAR_PULL_REQUEST o SONAR_BRANCH.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

PAGE_SIZE = 500
TIMEOUT_SECONDS = 300


def main():
    task_file, output = sys.argv[1:3]
    with open(task_file, encoding="utf-8") as f:
        task = dict(line.strip().split("=", 1) for line in f if "=" in line)
    server, project = task["serverUrl"].rstrip("/"), task["projectKey"]
    token = os.environ.get("SONAR_TOKEN")

    def get(path, **params):
        url = f"{server}/api/{path}?{urllib.parse.urlencode(params)}"
        request = urllib.request.Request(url)
        if token:
            request.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            sys.exit(f"Sonar respondio {error.code} en {path}: {error.read().decode()}")

    def get_all(path, key, **params):
        items, page = [], 1
        while True:
            data = get(path, p=page, ps=PAGE_SIZE, **params)
            items += data[key]
            if not data[key] or len(items) >= data["paging"]["total"]:
                return items
            page += 1

    # El scanner termina antes de que Sonar procese el analisis.
    deadline = time.time() + TIMEOUT_SECONDS
    while (status := get("ce/task", id=task["ceTaskId"])["task"]["status"]) != "SUCCESS":
        if status in ("FAILED", "CANCELED"):
            sys.exit(f"El analisis de Sonar termino en estado {status}")
        if time.time() > deadline:
            sys.exit("Sonar no termino de procesar el analisis a tiempo")
        time.sleep(5)

    scope = {}
    if os.environ.get("SONAR_PULL_REQUEST"):
        scope["pullRequest"] = os.environ["SONAR_PULL_REQUEST"]
    elif os.environ.get("SONAR_BRANCH"):
        scope["branch"] = os.environ["SONAR_BRANCH"]

    result = {
        "project": project,
        "issues": get_all("issues/search", "issues", componentKeys=project,
                          impactSoftwareQualities="SECURITY",
                          issueStatuses="OPEN,CONFIRMED", **scope),
        "hotspots": get_all("hotspots/search", "hotspots", projectKey=project,
                            status="TO_REVIEW", **scope),
    }
    with open(output, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    print(f"Sonar: {len(result['issues'])} issues y {len(result['hotspots'])} hotspots")


if __name__ == "__main__":
    main()
