"""Which connectors exist, what they accept, and whether they are usable."""

from __future__ import annotations

from . import base

_REGISTRY = {}


def register(cls) -> type:
    """Class decorator. A connector declares itself; nothing is hardcoded."""
    if not cls.id:
        raise ValueError(f"{cls.__name__} has no id")
    if cls.id in _REGISTRY:
        raise ValueError(f"two connectors claim the id {cls.id!r}")
    unknown = set(cls.supports) - base.SELECTOR_TYPES
    if unknown:
        raise ValueError(f"{cls.id} accepts unknown selector types: {sorted(unknown)}")
    unknown = set(cls.produces) - base.OBSERVATION_TYPES
    if unknown:
        raise ValueError(f"{cls.id} produces unknown observation types: {sorted(unknown)}")
    _REGISTRY[cls.id] = cls
    return cls


def available() -> dict:
    """Return every registered connector class by identifier."""
    return dict(_REGISTRY)


def get(connector_id: str, settings=None):
    """Return a configured instance of a connector, or None if it is unknown."""
    cls = _REGISTRY.get(connector_id)
    if cls is None:
        return None
    return cls(settings)


def accepts_map(settings=None) -> dict:
    """{connector_id: {selector types it accepts}}, for coverage checking.

    Only configured connectors are listed. A connector whose credentials are
    absent leaves its requirements uncovered, which is the honest state and the
    reason the Telegram and breach connectors can ship switched off.
    """
    out = {}
    for connector_id, cls in _REGISTRY.items():
        instance = cls((settings or {}).get(connector_id, {}))
        if instance.configured():
            out[connector_id] = set(cls.supports)
    return out


def answers_map(settings=None) -> dict:
    """{connector_id: {capabilities it claims}}, for coverage checking.

    Separate from `accepts_map` so a caller that only wants the type check
    keeps working. The two answer different questions: that map says which
    selectors a connector will take, this one says which questions it claims
    it can answer, and D1 was the consequence of having only the first.
    """
    out = {}
    for connector_id, cls in _REGISTRY.items():
        instance = cls((settings or {}).get(connector_id, {}))
        if instance.configured():
            out[connector_id] = set(cls.answers)
    return out


def describe_all(settings=None) -> list:
    """Describe every registered connector with its settings applied."""
    rows = []
    for connector_id, cls in sorted(_REGISTRY.items()):
        rows.append(cls((settings or {}).get(connector_id, {})).describe())
    return rows
