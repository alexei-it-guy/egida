import re
from pathlib import Path
from typing import Any

import yaml

from egida.core.models import AuditRule

ALLOWED_CHECKS = {
    "file_exists",
    "file_permissions",
    "file_content",
    "command_output",
    "collection",
    "service_status",
    "package_installed",
    "sysctl_value",
    "ssh_config",
}


def load_rules(directory: Path) -> list[AuditRule]:
    rules: list[AuditRule] = []
    for path in sorted(directory.rglob("*.yaml")):
        raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
        entries = raw if isinstance(raw, list) else raw.get("rules", [])
        for item in entries:
            rule = AuditRule.model_validate(_normalize_rule(item))
            if rule.check_type not in ALLOWED_CHECKS:
                raise ValueError(f"unsupported check type: {rule.check_type}")
            if rule.check_type == "command_output" and "command_key" not in rule.parameters:
                raise ValueError(f"{rule.id}: command_output requires a trusted command_key")
            file_check = rule.check_type in {"file_exists", "file_permissions", "file_content"}
            if file_check and not rule.parameters.get("path"):
                raise ValueError(f"{rule.id}: file checks require path")
            if rule.check_type == "ssh_config" and not rule.parameters.get("key"):
                raise ValueError(f"{rule.id}: ssh_config requires key")
            if rule.check_type == "collection":
                if not rule.parameters.get("command_key") and not rule.parameters.get("path"):
                    raise ValueError(f"{rule.id}: collection requires command_key or path")
            if rule.operator == "regex":
                for pattern in rule.expected_values:
                    try:
                        re.compile(str(pattern))
                    except re.error as exc:
                        raise ValueError(f"{rule.id}: invalid regex pattern: {exc}") from exc
            rules.append(rule)
    return rules


def _normalize_rule(item: dict[str, Any]) -> dict[str, Any]:
    """Accept the legacy EGIDA shape and the progressive-privilege shape."""
    normalized = dict(item)
    check = normalized.pop("check", None)
    if isinstance(check, dict):
        normalized["check_type"] = check.get("type")
        parameters = dict(normalized.get("parameters", {}))
        parameters.update({key: value for key, value in check.items() if key != "type"})
        normalized["parameters"] = parameters
        normalized.setdefault("expected_values", check.get("expected", []))
        if "operator" in check:
            normalized["operator"] = check["operator"]
    remediation = normalized.pop("remediation", None)
    if isinstance(remediation, dict):
        normalized.setdefault("remediation_recommendation", remediation.get("description", ""))
    if "platforms" in normalized and "supported_distributions" not in normalized:
        normalized["supported_distributions"] = normalized["platforms"]
    if "distribution" in normalized and not normalized.get("supported_distributions"):
        normalized["supported_distributions"] = [normalized["distribution"]]
    return normalized
