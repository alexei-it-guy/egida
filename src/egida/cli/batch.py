"""Batch audits of an inventory: per-host report files, the summary and the exit code."""

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from egida.core.models import AuditReport, AuditRule, InventoryTarget, ResultStatus
from egida.core.scoring import compute_score

REPORT_EXTENSIONS = {"json": "json", "markdown": "md", "html": "html"}
# Anything but letters, digits and ``._@-``, and any run of dots, becomes ``_``.
_UNSAFE = re.compile(r"[^A-Za-z0-9._@-]+|\.{2,}")


def target_label(item: InventoryTarget) -> str:
    """``user@host``, with ``:port`` when it is not 22."""
    label = f"{item.user}@{item.host}"
    return label if item.port == 22 else f"{label}:{item.port}"


@dataclass
class HostOutcome:
    """One inventory target: its report, or why it could not be audited."""

    item: InventoryTarget
    report: AuditReport | None = None
    error: str | None = None
    report_file: str | None = None

    @property
    def label(self) -> str:
        return target_label(self.item)

    def counts(self) -> Counter[str]:
        if self.report is None:
            return Counter()
        return Counter(result.status.value for result in self.report.results)


@dataclass
class BatchSummary:
    outcomes: list[HostOutcome]
    rules: list[AuditRule] = field(default_factory=list)

    @property
    def exit_code(self) -> int:
        """2 when a host was unreachable or a check ended ERROR, 1 on a FAIL, else 0."""
        if any(outcome.report is None for outcome in self.outcomes):
            return 2
        counts = [outcome.counts() for outcome in self.outcomes]
        if any(count[ResultStatus.ERROR.value] for count in counts):
            return 2
        if any(count[ResultStatus.FAIL.value] for count in counts):
            return 1
        return 0

    def score(self, outcome: HostOutcome) -> int | None:
        if outcome.report is None:
            return None
        return compute_score(self.rules, outcome.report.results)

    def index(self, profile: str) -> dict[str, object]:
        """The ``index.json`` written next to the per-host reports."""
        hosts: list[dict[str, object]] = []
        for outcome in self.outcomes:
            entry: dict[str, object] = {"target": outcome.label}
            if outcome.report is None:
                entry.update(status="unreachable", error=outcome.error)
            else:
                entry.update(
                    status="audited",
                    score=self.score(outcome),
                    coverage=outcome.report.audit_coverage,
                    counts=dict(sorted(outcome.counts().items())),
                    report=outcome.report_file,
                )
            hosts.append(entry)
        return {"profile": profile, "exit_code": self.exit_code, "hosts": hosts}

    def table(self) -> list[str]:
        """One line per host: score, FAIL, ERROR and the other checks, or the error."""
        width = max([len("Target"), *(len(outcome.label) for outcome in self.outcomes)])
        lines = [f"{'Target':<{width}}  Score  FAIL  ERROR  Checks"]
        for outcome in self.outcomes:
            if outcome.report is None:
                lines.append(f"{outcome.label:<{width}}  unreachable: {outcome.error}")
                continue
            counts = outcome.counts()
            score = self.score(outcome)
            lines.append(
                f"{outcome.label:<{width}}  {'-' if score is None else score:>5}  "
                f"{counts[ResultStatus.FAIL.value]:>4}  {counts[ResultStatus.ERROR.value]:>5}  "
                f"{len(outcome.report.results):>6}"
            )
        audited = sum(outcome.report is not None for outcome in self.outcomes)
        lines.append(
            f"Hosts: {len(self.outcomes)} | audited: {audited} | "
            f"unreachable: {len(self.outcomes) - audited}"
        )
        return lines


def report_names(items: list[InventoryTarget], output: str) -> list[str]:
    """A distinct, filesystem-safe report file name for each target, in order."""
    extension = REPORT_EXTENSIONS[output]
    used: set[str] = set()
    names: list[str] = []
    for item in items:
        stem = _UNSAFE.sub("_", target_label(item).replace(":", "_")).strip("._") or "host"
        name, number = f"{stem}.{extension}", 2
        while name.lower() in used or name.lower() == "index.json":
            name, number = f"{stem}-{number}.{extension}", number + 1
        used.add(name.lower())
        names.append(name)
    return names


def prepare_report_dir(path: Path) -> None:
    """Create the report directory; refuse a path that is a file."""
    if path.exists() and not path.is_dir():
        raise ValueError(f"{path} exists and is not a directory")
    path.mkdir(parents=True, exist_ok=True)
