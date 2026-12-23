"""Reading settings, with an error a person can act on.

Configuration is a JSON file an operator edits, so a typo is the normal case
rather than an exceptional one. Measured before this module existed:
`delay: "fast"` raised `ValueError: could not convert string to float:
'fast'` from inside a constructor, naming neither the setting nor the file.

Two rules. **Fail loudly but usefully**: the message names the setting, what
was given and what is allowed. **Refuse a value that silently breaks
politeness**: `delay: -1` was accepted and removed the pacing that keeps this
tool unremarkable to a source that publishes no rate limits, which is worse
than a crash because nothing reports it.
"""
from __future__ import annotations


class SettingError(ValueError):
    """A setting a person needs to correct, named."""


def number(settings: dict, key: str, default: float, low: float,
           high: float) -> float:
    """Read a number setting and check it is within bounds."""
    value = settings.get(key, default)
    if value is None:
        raise SettingError(
            "%s must be a number between %g and %g, but it is null"
            % (key, low, high))
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise SettingError(
            "%s must be a number between %g and %g, but it is %s"
            % (key, low, high, type(value).__name__))
    try:
        number_value = float(value)
    except (TypeError, ValueError):
        raise SettingError(
            "%s must be a number between %g and %g, but it is %r"
            % (key, low, high, value)) from None
    if not low <= number_value <= high:
        raise SettingError(
            "%s must be between %g and %g, but it is %g"
            % (key, low, high, number_value))
    return number_value


def whole(settings: dict, key: str, default: int, low: int,
          high: int) -> int:
    """Read a whole-number setting and check it is within bounds."""
    return int(number(settings, key, default, low, high))


def text(settings: dict, key: str, default: str = "") -> str:
    """Read a text setting, falling back to default when it is missing."""
    value = settings.get(key, default)
    if value is None:
        return default
    if not isinstance(value, str):
        raise SettingError("%s must be text, but it is %s"
                           % (key, type(value).__name__))
    return value
