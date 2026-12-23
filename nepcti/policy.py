"""Maps a fired rule to an action, per class of machine."""

from __future__ import annotations

import json
from pathlib import Path

from .config import ROOT

ACTIONS = ("allow", "monitor", "alert", "block")
STRENGTH = {action: index for index, action in enumerate(ACTIONS)}

DEFAULT_ASSET_CLASS = "corporate"


class Policy:
    """The rule policy: for each type of machine, what action each rule leads to."""
    def __init__(self, data: dict):
        self._classes = data.get("asset_classes", {})
        if not self._classes:
            raise ValueError("policy file has no asset_classes")

    @property
    def asset_classes(self) -> list:
        """Return the names of the machine types the policy defines."""
        return sorted(self._classes)

    def _profile(self, asset_class: str) -> dict:
        if asset_class not in self._classes:
            raise ValueError(f"unknown asset class: {asset_class!r}")
        return self._classes[asset_class]

    def describe(self, asset_class: str) -> str:
        """Return the plain-language description of a machine type."""
        return self._profile(asset_class).get("description", "")

    def default_action(self, asset_class: str) -> str:
        """Return the action for a machine type when no rule fires, falling back to allow."""
        action = self._profile(asset_class).get("default", "allow")
        return action if action in STRENGTH else "allow"

    def action_for(self, asset_class: str, rule_id: str) -> str:
        """Return the action a rule leads to on a machine type, falling back to monitor."""
        action = self._profile(asset_class).get("rules", {}).get(rule_id, "monitor")
        return action if action in STRENGTH else "monitor"

    def strongest(self, actions) -> str:
        """Return the strongest of several actions, so that block outranks alert and alert outranks monitor."""
        best = "allow"
        for action in actions:
            if STRENGTH.get(action, 0) > STRENGTH[best]:
                best = action
        return best


def load(path=None) -> Policy:
    """Load the policy file, by default config/policy.json."""
    config_path = Path(path) if path else ROOT / "config" / "policy.json"
    return Policy(json.loads(config_path.read_text(encoding="utf-8")))
