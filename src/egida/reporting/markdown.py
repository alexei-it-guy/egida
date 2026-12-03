from pathlib import Path

from egida.core.models import AuditReport


def _cell(text: str | None, limit: int = 300) -> str:
    return (text or "").replace("|", "/").replace("\n", " ")[:limit]


def write_markdown(report: AuditReport, destination: Path) -> None:
    facts = report.target_facts
    rows = [
        f"# EGIDA audit {report.audit_id}",
        "",
        f"- Target: {report.target.host} ({report.target.kind})",
        f"- Distribution: {report.distribution or 'unknown'}",
        f"- Kernel: {report.kernel or 'unknown'}",
    ]
    if facts is not None:
        rows.append(f"- Audit user: {facts.user or 'unknown'} (uid {facts.uid})")
        if facts.host_key_fingerprint:
            rows.append(f"- Verified host key: `{facts.host_key_fingerprint}`")
    rows.extend(
        [
            f"- Privilege mode: {report.privilege_mode} "
            f"(authorization: {report.authorization_status})",
            f"- Coverage: {report.audit_coverage:.0%}",
            "",
        ]
    )
    if report.execution_errors:
        rows.extend(["## Execution errors", ""])
        rows.extend(f"- {_cell(error)}" for error in report.execution_errors)
        rows.append("")
    rows.extend(
        [
            "## Results",
            "",
            "| Rule | Status | Privilege | Detail | Evidence |",
            "|---|---|---|---|---|",
        ]
    )
    rows.extend(
        f"| {r.rule_id} | {r.status} | {r.privilege_level} | "
        f"{_cell(r.error or r.limitation)} | {_cell(r.evidence)} |"
        for r in report.results
    )
    destination.write_text("\n".join(rows) + "\n", encoding="utf-8")
