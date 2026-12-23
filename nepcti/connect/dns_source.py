"""DNS: existence, mail preparation and posture.

The backbone of collection. It is the only source that works uniformly across
every namespace, it costs nothing, and for Nepal it carries the early warning
that registration feeds cannot, because .np publishes no zone file and no RDAP
(COLLECTION.md section 1).
"""

from __future__ import annotations

from .. import dnsq
from . import base
from .registry import register


@register
class DnsConnector(base.Connector):
    """Looks up what a name resolves to, its mail servers and its name servers."""
    id = "dns"
    name = "DNS"
    kind = "dns"
    supports = frozenset({"domain"})
    produces = frozenset({"dns_record", "hostname"})
    # what a name resolves to, and whether somebody configured mail
    # on it, which is the signal that a lookalike is being prepared
    answers = frozenset({"dns_evidence", "mail_posture"})
    requires = {"network": True}
    risk = "low"
    risk_note = "ordinary resolution; no content is fetched"
    rate = {"per_minute": 600, "per_day": 500000}

    # A resolver that answers at all answers truthfully about absence, so an
    # empty here is a real empty. That is what makes DNS the control for
    # everything else.
    can_verify_empty = True

    # Queried for every selector: existence, mail preparation, delegation.
    RECORDS = ("A", "MX", "NS")

    def __init__(self, settings=None):
        super().__init__(settings)
        self._resolver = dnsq.Resolver(timeout=float(self.settings.get("timeout", 3.0)))

    def health(self) -> base.Health:
        """Resolve a name that must exist. If it does not, the resolver is wrong."""
        import time

        control = self.settings.get("control", "one.one.one.one")
        started = time.monotonic()
        answer = self._resolver.addresses(control)
        elapsed = int((time.monotonic() - started) * 1000)
        if answer.status == dnsq.OK and answer.records:
            return base.Health(base.UP, f"{control} resolved", latency_ms=elapsed)
        return base.Health(
            base.DOWN,
            f"the control name {control} did not resolve, so an empty answer "
            "from this resolver cannot be trusted",
            latency_ms=elapsed,
        )

    def search(self, selector, window=None, budget=None) -> base.Result:
        """Collect for one selector, returning a Result with the items found or the reason for failure."""
        if not self.accepts(selector.type):
            return base.Result(base.FAILED, detail=f"dns does not take {selector.type}")

        self._pace()
        host = selector.value
        found, queries, failures, resolved = [], 0, 0, False

        for record in self.RECORDS:
            queries += 1
            answer = self._resolver.query(host, record)
            if answer.status not in dnsq.CONCLUSIVE:
                # A timeout or a resolver error. Not knowing is not the same as
                # knowing there is nothing.
                failures += 1
                continue
            if answer.status != dnsq.OK:
                continue
            for value in answer.records:
                observation = self._observation(host, record, value)
                if observation is not None:
                    found.append(observation)
            if answer.records:
                # Any answer at all means the name exists. A name with an MX and
                # no A record still exists, and for business email compromise it
                # is the more interesting case.
                resolved = True

        if resolved:
            # Emitted first, so the records that follow can be linked back to
            # the name they belong to.
            # The fact that the name exists at all is the answer most
            # requirements are actually asking for, so it is recorded in its own
            # right rather than left implicit in the records.
            found.insert(0, base.Observation(
                type="hostname", value=host, connector=self.id,
                selector=selector.value, source_ref="dns:A", confidence=0.95,
                extra={"resolved": True},
            ))

        if found:
            return base.Result(base.OK, found, queries=queries)
        if failures:
            return base.Result(base.EMPTY_UNVERIFIED,
                               detail=f"{failures} of {queries} lookups were inconclusive",
                               queries=queries)
        # Nothing found and the resolver was working. For a generated lookalike
        # that is the normal and useful answer.
        return base.Result(base.EMPTY_VERIFIED, queries=queries)

    def _observation(self, host, record, value):
        """One record, typed by what it actually holds.

        An A record holds an address, an MX and an NS hold a hostname, and an MX
        arrives as a (priority, target) pair. Emitting all three as one type
        meant an address was stored as a hostname and every MX was rejected as
        malformed.
        """
        extra = {"record": record, "host": host}

        if record in ("A", "AAAA"):
            return base.Observation(
                type="ip", value=str(value)[:45], connector=self.id,
                selector=host, source_ref=f"dns:{record}", confidence=0.95,
                extra=extra,
            )

        if record == "MX":
            if isinstance(value, (tuple, list)) and len(value) == 2:
                priority, target = value
                extra["priority"] = priority
            else:
                target = value
            # An MX on a lookalike is business email compromise preparation
            # rather than web phishing, and is acted on differently.
            extra["mail_exchanger_for"] = host
            return base.Observation(
                type="hostname", value=str(target)[:253].rstrip("."),
                connector=self.id, selector=host, source_ref="dns:MX",
                confidence=0.9, extra=extra,
            )

        if record == "NS":
            return base.Observation(
                type="hostname", value=str(value)[:253].rstrip("."),
                connector=self.id, selector=host, source_ref="dns:NS",
                confidence=0.9, extra=extra,
            )
        return None
