"""DNS queries with real timeouts, and an answer that says why it is empty.

Phase 2 had to admit that `socket.getaddrinfo` ignores
`socket.setdefaulttimeout`, so there was no reliable per-query timeout. This
module is the promised replacement: dnspython gives a per-query timeout, a
choice of resolver, and separate exceptions for the cases that matter.

The important part is the second half of the docstring title. An empty answer
has several causes, and treating them as one is how a tool reports a bank as
having no DMARC record when the truth is that the lookup timed out. The research
behind this thesis hit exactly that problem with crt.sh, where an empty list
meant either "no certificate" or "service overloaded", and solved it with a
control query. Here the resolver tells us directly, so every answer carries a
status and nothing downstream has to guess.

Queries are visible to whoever runs the resolver, and an authoritative
nameserver sees queries for its own zone. For the posture audit that is the
institutions' own DNS, which is unremarkable. For probing attacker-registered
lookalikes it is not, which is why gate.py keeps DNS off by default.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import safety

DEFAULT_TIMEOUT = 3.0
DEFAULT_LIFETIME = 6.0

OK = "ok"
NO_RECORD = "no_record"
NO_DOMAIN = "no_domain"
TIMEOUT = "timeout"
ERROR = "error"
UNAVAILABLE = "unavailable"

CONCLUSIVE = (OK, NO_RECORD, NO_DOMAIN)


@dataclass
class Answer:
    """The result of one DNS question, with a status that separates no answer from an error."""
    name: str
    rtype: str
    status: str
    records: list = field(default_factory=list)
    detail: str = ""

    @property
    def conclusive(self) -> bool:
        """True when the answer tells us something about the world.

        A timeout or a server failure is not evidence that a record is absent.
        """
        return self.status in CONCLUSIVE

    def __bool__(self) -> bool:
        return self.status == OK and bool(self.records)


def available() -> bool:
    """Return True if dnspython is installed."""
    try:
        import dns.resolver  # noqa: F401
    except ImportError:
        return False
    return True


class Resolver:
    """A thin wrapper so the rest of the tool never imports dnspython."""

    def __init__(self, timeout=DEFAULT_TIMEOUT, lifetime=DEFAULT_LIFETIME,
                 nameservers=None):
        self.timeout = float(timeout)
        self.lifetime = float(lifetime)
        self.nameservers = list(nameservers) if nameservers else None
        self._resolver = None
        self._module = None
        if available():
            import dns.resolver

            self._module = dns.resolver
            self._resolver = dns.resolver.Resolver(configure=not self.nameservers)
            self._resolver.timeout = self.timeout
            self._resolver.lifetime = self.lifetime
            if self.nameservers:
                self._resolver.nameservers = self.nameservers

    @property
    def usable(self) -> bool:
        """Return True if DNS queries can be made."""
        return self._resolver is not None

    def query(self, name: str, rtype: str) -> Answer:
        """Ask one DNS question and return an Answer; names are length-checked first."""
        if not self.usable:
            return Answer(name, rtype, UNAVAILABLE,
                          detail="dnspython is not installed")
        name = safety.truncate_input(name).strip().rstrip(".")
        if not name or len(name) > 253:
            return Answer(name, rtype, ERROR, detail="not a usable name")
        module = self._module
        try:
            answer = self._resolver.resolve(name, rtype)
        except module.NXDOMAIN:
            return Answer(name, rtype, NO_DOMAIN, detail="the name does not exist")
        except (module.NoAnswer, module.NoMetaqueries):
            return Answer(name, rtype, NO_RECORD,
                          detail=f"the name exists but has no {rtype} record")
        except module.LifetimeTimeout:
            return Answer(name, rtype, TIMEOUT, detail="the lookup timed out")
        except module.NoNameservers as error:
            return Answer(name, rtype, ERROR,
                          detail=safety.strip_control(str(error))[:200])
        except Exception as error:
            return Answer(name, rtype, ERROR,
                          detail=safety.strip_control(str(error))[:200])
        records = []
        for item in answer:
            if rtype == "TXT":
                try:
                    joined = b"".join(item.strings).decode("utf-8", "replace")
                except Exception:
                    joined = safety.strip_control(str(item))
                records.append(safety.strip_control(joined)[:1000])
            elif rtype == "MX":
                records.append(
                    (int(item.preference), str(item.exchange).rstrip(".").lower())
                )
            else:
                records.append(safety.strip_control(str(item))[:200])
        return Answer(name, rtype, OK, records=records)

    def txt(self, name: str) -> Answer:
        """Look up the TXT records of a name."""
        return self.query(name, "TXT")

    def mx(self, name: str) -> Answer:
        """Look up the mail servers of a name."""
        return self.query(name, "MX")

    def addresses(self, name: str) -> Answer:
        """A or AAAA, used to decide whether a generated name is registered."""
        answer = self.query(name, "A")
        if answer.status in (NO_RECORD, NO_DOMAIN):
            sixth = self.query(name, "AAAA")
            if sixth.status == OK:
                return sixth
            if answer.status == NO_DOMAIN and sixth.status == NO_RECORD:
                return sixth
        return answer
