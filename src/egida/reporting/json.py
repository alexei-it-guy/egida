import json
from pathlib import Path

from egida.core.models import AuditReport


def write_json(report: AuditReport, destination: Path) -> None:
    destination.write_text(json.dumps(report.model_dump(mode="json"), indent=2), encoding="utf-8")
