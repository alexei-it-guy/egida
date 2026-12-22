"""YAML inventories: a list of SSH targets, bare or under a ``targets`` key."""

from pathlib import Path

import yaml

from egida.core.models import InventoryTarget


def parse_inventory(text: str) -> list[InventoryTarget]:
    """Parse inventory YAML; raises ValueError (including pydantic errors) when invalid."""
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"inventory is not valid YAML: {exc}") from exc
    if isinstance(raw, list):
        entries: object = raw
    elif isinstance(raw, dict):
        entries = raw.get("targets", [])
    else:
        entries = []
    if not isinstance(entries, list):
        raise ValueError("inventory targets must be a list")
    targets: list[InventoryTarget] = []
    for item in entries:
        if not isinstance(item, dict):
            raise ValueError("each inventory target must be a mapping")
        targets.append(InventoryTarget.model_validate(item))
    return targets


def load_inventory(path: Path) -> list[InventoryTarget]:
    return parse_inventory(path.read_text(encoding="utf-8"))
