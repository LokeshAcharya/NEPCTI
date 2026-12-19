"""Connectors: one interface for every source (DESIGN.md section 14)."""

from .base import (Connector, Health, Observation, Result, Selector,
                   DOWN, EMPTY_UNVERIFIED, EMPTY_VERIFIED, FAILED,
                   NEEDS_CREDENTIALS, OK, RATE_LIMITED, UNKNOWN, UP)
from .registry import (accepts_map, answers_map, available, describe_all,
                       get, register)

# Importing a connector module is what registers it.
from . import (appstore, archive, crtsh, dns_source,  # noqa: F401
               hibp, leaksite, npregistry, nrd, onion, onionsearch, openphish, ransomlook, rdap, reddit,
               searxng, telegram, urlscan)

__all__ = ["Connector", "Health", "Observation", "Result", "Selector",
           "accepts_map", "answers_map", "available", "describe_all", "get",
           "register",
           "OK", "EMPTY_VERIFIED", "EMPTY_UNVERIFIED", "RATE_LIMITED", "FAILED",
           "UP", "DOWN", "UNKNOWN", "NEEDS_CREDENTIALS"]
