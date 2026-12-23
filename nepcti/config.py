"""Configuration loading, including where a source's credential comes from.

Settings for a source used to have nowhere to live. `Config` carried no
`connectors` field, `load` ignored a `connectors` section, and the one caller
read it with `getattr(cfg, "connectors", {})`, which always returned an empty
dict. So a key written into the config file was silently ignored and every
keyed source stayed `needs_credentials` no matter what an operator did. This is
that path, with three places to put a value and a stated precedence:

1. a `connectors` section in the main config file, for settings that are not
   secret: a SearXNG base URL, a feed URL, a list of channels, a delay;
2. a separate credentials file, `config/credentials.json` by default, for the
   secrets, so the main config stays safe to copy, paste into a thesis
   appendix or hand to a supervisor;
3. an environment variable, `NEPCTI_<SOURCE>_<SETTING>` in upper case, which
   wins over both and leaves no key on disk at all.

Nothing here prints a value, and `redacted()` exists for anything that reports
configuration to a person or a log.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# A setting whose name says it is a secret. Used only to decide what to hide
# when configuration is shown, never to decide what to load.
SECRET_HINTS = ("key", "token", "secret", "password", "credential")

ENV_PREFIX = "NEPCTI_"


@dataclass
class Config:
    """Paths and settings read from config/nepcti.json."""
    root: Path
    research_dir: Path
    db_path: Path
    out_dir: Path
    expected_counts: dict = field(default_factory=dict)
    limits: dict = field(default_factory=dict)
    indicator_ttl_days: dict = field(default_factory=dict)
    # Per-source settings, keyed by the source's own id: {"search":
    # {"base_url": "..."}}. Empty when nothing is configured, which is what
    # every keyed source then reports.
    connectors: dict = field(default_factory=dict)


def load(path=None) -> Config:
    """Load the configuration file, resolving relative paths against the tool folder."""
    config_path = Path(path) if path else ROOT / "config" / "nepcti.json"
    raw = json.loads(config_path.read_text(encoding="utf-8"))

    def resolve(value):
        """Turn a configured path into an absolute one."""
        candidate = Path(value).expanduser()
        return candidate if candidate.is_absolute() else (ROOT / candidate).resolve()

    return Config(
        root=ROOT,
        research_dir=resolve(raw["research_dir"]),
        db_path=resolve(raw["db_path"]),
        out_dir=resolve(raw["out_dir"]),
        expected_counts=raw.get("expected_counts", {}),
        limits=raw.get("limits", {}),
        indicator_ttl_days=raw.get("indicator_ttl_days", {}),
        connectors=_connector_settings(raw, config_path),
    )


def _merge(base: dict, extra: dict, where: str = "connectors") -> dict:
    """Overlay per source, so a credentials file adds a key without replacing
    the base URL that sits beside it in the main config.

    A value that is not a mapping raises rather than being skipped. Writing
    `"search": "http://localhost:8888"` instead of
    `"search": {"base_url": "http://localhost:8888"}` is the obvious mistake to
    make, and skipping it in silence leaves the source reporting that it needs
    configuration while the operator is looking at the setting they just wrote.
    """
    out: dict = {}
    for section in (base, extra):
        for source, values in (section or {}).items():
            if not isinstance(values, dict):
                raise ValueError(
                    f"{where}: the settings for {source!r} must be an object"
                    f" of setting names to values, but it is"
                    f" {type(values).__name__}."
                    f" Write \"{source}\": {{\"setting\": \"value\"}}"
                    f" rather than a bare value.")
            # A key beginning with an underscore is a comment, not a
            # setting. The example credentials file annotates each block with
            # where its key comes from, and without this those annotations
            # were handed to the connector as settings and printed on the
            # `nepcti source` screen as though they were configuration.
            out.setdefault(str(source), {}).update(
                {k: v for k, v in values.items() if not str(k).startswith("_")})
    return out


def _from_environment(known: set) -> dict:
    """`NEPCTI_SEARCH_BASE_URL` becomes {"search": {"base_url": ...}}.

    A source id is matched by longest name first, because `hibp_domain` and
    `hibp` would otherwise be ambiguous and the wrong split would put the
    value under a source that does not exist.
    """
    found: dict = {}
    ordered = sorted(known, key=len, reverse=True)
    for name, value in os.environ.items():
        if not name.startswith(ENV_PREFIX) or not value:
            continue
        rest = name[len(ENV_PREFIX):].lower()
        for source in ordered:
            prefix = source.replace("-", "_") + "_"
            if rest.startswith(prefix):
                setting = rest[len(prefix):]
                if setting:
                    found.setdefault(source, {})[setting] = value
                break
    return found


def _connector_settings(raw: dict, config_path: Path) -> dict:
    settings = _merge({}, raw.get("connectors", {}),
                      where=f"{config_path}, connectors")

    # The credentials file is named in the config so a deployment can put it
    # outside the repository, and defaults to beside the config otherwise.
    named = raw.get("credentials_file", "credentials.json")
    secrets_path = Path(named).expanduser()
    if not secrets_path.is_absolute():
        secrets_path = (config_path.parent / secrets_path).resolve()
    if secrets_path.exists():
        try:
            loaded = json.loads(secrets_path.read_text(encoding="utf-8"))
        except ValueError as error:
            raise ValueError(
                f"{secrets_path} is not valid JSON: {error}. A credential"
                " file that cannot be read has to stop the run, because the"
                " alternative is a source reporting an empty answer when it"
                " was never asked.") from error
        settings = _merge(settings, loaded.get("connectors", loaded),
                          where=f"{secrets_path}, connectors")

    # Only look at the registry when there is something in the environment to
    # match against it. Importing the connector package costs about 220 ms and
    # was being paid by every config load, including by commands that never
    # touch a source, and it puts config in front of connect in the import
    # order for no reason the common path needs.
    prefixed = any(name.startswith(ENV_PREFIX) for name in os.environ)
    if prefixed:
        # A block declared with no settings still names a source the
        # environment may fill in, so the emptying happens after this and not
        # before it. Dropping it first was my own mistake and it meant
        # `"leaksite": {}` plus `NEPCTI_LEAKSITE_API_KEY` configured nothing.
        known = set(settings) | _known_sources()
        settings = _merge(settings, _from_environment(known))
    return {source: values for source, values in settings.items() if values}


def _known_sources() -> set:
    """Every registered source id, so an environment variable can name one
    that nothing has configured yet."""
    try:
        from . import connect
    except ImportError:
        return set()
    try:
        return {row["id"] for row in connect.describe_all()}
    except Exception:                      # noqa: BLE001
        # The registry failing to describe itself must not stop configuration
        # from loading: the environment is then matched against whatever the
        # files already name.
        return set()


def unmatched_environment(known=None) -> list:
    """`NEPCTI_*` variables that name no source, so a typo can be reported.

    The trap this exists for: SearXNG's source id is `search`, so the obvious
    `NEPCTI_SEARXNG_BASE_URL` matches nothing. Dropping it in silence leaves an
    operator certain they configured a source that was never told anything.
    Reported rather than raised, because an unrelated variable sharing the
    prefix must not stop every command from running.
    """
    prefixed = [name for name in os.environ if name.startswith(ENV_PREFIX)]
    if not prefixed:
        return []
    sources = set(known) if known is not None else _known_sources()
    matched = _from_environment(sources)
    accounted = {
        f"{ENV_PREFIX}{source}_{setting}".upper().replace("-", "_")
        for source, values in matched.items() for setting in values}
    return sorted(name for name in prefixed if name.upper() not in accounted)


def redacted(settings: dict) -> dict:
    """The same settings with anything secret replaced by its length.

    For showing configuration to a person. A key's presence and length are
    what an operator needs to confirm they pasted the whole thing; the value
    itself is never what they are checking.
    """
    out: dict = {}
    for source, values in (settings or {}).items():
        shown = {}
        for key, value in (values or {}).items():
            if any(hint in key.lower() for hint in SECRET_HINTS):
                shown[key] = (f"set, {len(str(value))} characters" if value
                              else "not set")
            else:
                shown[key] = value
        out[source] = shown
    return out
