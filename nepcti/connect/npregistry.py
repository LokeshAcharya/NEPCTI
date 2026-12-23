"""Registration dates for .np, from the registry's own lookup.

Nepal publishes no RDAP, no port 43 WHOIS and no zone file, so the 51 official
domains under .np have no standards-based route to a registration date. IANA's
own WHOIS record for the TLD says so and points at a web form. That form does
carry dates, and this reads it (COLLECTION.md section 1.1).

It is an enrichment source and not a discovery source. It answers "when was
this registered" for a name already in hand, and it cannot answer "what was
registered yesterday", because there is no feed and no bulk export. Discovery
for .np stays generate-and-probe.

Two things make it awkward and both are handled here. The POST redirects, and
the redirect target is the answer: /domainwhoisdetail means registered,
/domainavailable means not. And every domain that existed when the registry was
migrated carries one shared timestamp, 2013-09-13 05:19:06, which is a database
migration artefact rather than a registration date. That value is reported as a
floor, "on or before 2013-09-13", and never as an age.

Rate limiting is deliberately slow. This is one organisation's web form, not an
API, and its terms should be read before any use beyond research.
"""

from __future__ import annotations

import http.cookiejar
import time
import urllib.error
import urllib.parse
import urllib.request

from .. import safety
from . import base
from .registry import register

ORIGIN = "https://register.com.np"
FORM = f"{ORIGIN}/whois-lookup"
POST = f"{ORIGIN}/checkdomain_whois"

# Every domain that predates the registry migration carries this one value.
MIGRATION_SENTINEL = "2013-09-13 05:19:06"
MIGRATION_FLOOR = "2013-09-13"

EXTENSIONS = (".com.np", ".edu.np", ".gov.np", ".net.np", ".org.np",
              ".info.np", ".mil.np", ".name.np", ".coop.np")


@register
class NpRegistryConnector(base.Connector):
    """Looks up registration details of .np domains from the national registry."""
    id = "npregistry"
    name = "Registration data (.np registry lookup)"
    kind = "registration"
    supports = frozenset({"domain"})
    produces = frozenset({"hostname"})
    # the only route to a .np registration date
    answers = frozenset({"registration_evidence"})
    requires = {"network": True}
    risk = "medium"
    risk_note = ("one organisation's web form rather than an API; queried "
                 "slowly, and its terms should be read before deployment")
    # About one query every two seconds, as used in the research.
    rate = {"per_minute": 30, "per_day": 2000}
    can_verify_empty = True

    # A name certainly registered under .np, and already public in this project.
    CANARY = "nabilbank.com.np"

    def __init__(self, settings=None):
        super().__init__(settings)
        self.timeout = float(self.settings.get("timeout", 20.0))
        self.min_interval = float(self.settings.get("min_interval", 2.0))
        self._last = 0.0

    def _pace(self) -> None:
        """Slower than the base pacing, because this is somebody's web form."""
        super()._pace()
        gap = time.monotonic() - self._last
        if gap < self.min_interval:
            time.sleep(self.min_interval - gap)
        self._last = time.monotonic()

    def _opener(self):
        jar = http.cookiejar.CookieJar()
        return urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(jar),
            urllib.request.HTTPRedirectHandler(),
        )

    def _read(self, opener, request):
        try:
            with opener.open(request, timeout=self.timeout) as response:
                raw = response.read(2 * 1024 * 1024)
                return (raw.decode("utf-8", errors="replace"),
                        response.geturl(), "")
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                return "", "", "rate limited"
            return "", "", f"http {exc.code}"
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return "", "", str(exc)[:120]

    def _lookup(self, host: str):
        """Return (fields, landed_url, error). fields is None when it failed."""
        name, extension = split_name(host)
        if not extension:
            return None, "", f"{host} is not a .np name this form accepts"

        opener = self._opener()
        page, _, error = self._read(
            opener,
            urllib.request.Request(FORM, headers={
                "User-Agent": "nepcti/0.1 (threat intelligence research)",
                "Accept": "text/html",
            }),
        )
        if error:
            return None, "", error
        token = csrf_token(page)
        if not token:
            return None, "", "the form carried no token, so its shape changed"

        body = urllib.parse.urlencode({
            "_token": token,
            "domainName": name,
            "domainExtension": extension,
        }).encode()
        page, landed, error = self._read(
            opener,
            urllib.request.Request(POST, data=body, headers={
                "User-Agent": "nepcti/0.1 (threat intelligence research)",
                "Content-Type": "application/x-www-form-urlencoded",
                "Referer": FORM,
                "Accept": "text/html",
            }),
        )
        if error:
            return None, landed, error
        return parse_record(page), landed, ""

    def health(self) -> base.Health:
        """Check the source with a known query and report whether it is up, down or needs configuration."""
        started = time.monotonic()
        fields, landed, error = self._lookup(self.CANARY)
        elapsed = int((time.monotonic() - started) * 1000)
        if fields is None:
            return base.Health(base.DOWN, error, latency_ms=elapsed)
        if "domainavailable" in landed.lower():
            return base.Health(
                base.DOWN,
                f"the canary {self.CANARY} came back unregistered, which it is "
                "not, so the form is not answering truthfully",
                latency_ms=elapsed)
        # The canary predates the registry migration, so its date is the
        # shared sentinel and arrives as a floor. A floor is a parsed record,
        # and treating it as a failure reported the source as down while it
        # was answering correctly.
        if not (fields.get("registered") or fields.get("registered_floor")):
            return base.Health(base.DOWN,
                               "the canary record carried no date, so the "
                               "page's shape has changed",
                               latency_ms=elapsed)
        return base.Health(base.UP, "the canary returned a dated record",
                           latency_ms=elapsed)

    def search(self, selector, window=None, budget=None) -> base.Result:
        """Collect for one selector, returning a Result with the items found or the reason for failure."""
        if not self.accepts(selector.type):
            return base.Result(base.FAILED,
                               detail=f"npregistry does not take {selector.type}")
        host = selector.value.strip().rstrip(".").lower()
        if not safety.is_valid_hostname(host):
            return base.Result(base.FAILED, detail="not a usable name")
        if not split_name(host)[1]:
            return base.Result(
                base.NOT_COVERED,
                detail="this registry serves .np names only")

        self._pace()
        fields, landed, error = self._lookup(host)
        if fields is None:
            status = base.RATE_LIMITED if error == "rate limited" else base.FAILED
            return base.Result(status, detail=error)

        if "domainavailable" in landed.lower():
            # The redirect target is the answer, which beats parsing prose.
            return base.Result(base.EMPTY_VERIFIED,
                               detail="the registry has no such domain")
        if not (fields.get("registered") or fields.get("registered_floor")):
            health = self.cached_health()
            if health.trusts_empty:
                return base.Result(base.EMPTY_VERIFIED,
                                   detail="the record carried no date")
            return base.Result(base.EMPTY_UNVERIFIED, detail=health.detail)

        extra = {"registration_source": "npregistry"}
        extra.update(fields)
        return base.Result(base.OK, [base.Observation(
            type="hostname",
            value=host,
            connector=self.id,
            selector=selector.value,
            # A floor is not a first_seen. Putting one there would date the
            # observation to the registry's migration rather than to anything
            # observed about this name.
            first_seen=fields.get("registered", ""),
            source_ref="npregistry",
            confidence=0.9,
            # Registry contact addresses are dropped by normalise.minimise,
            # which records that they were dropped. No requirement asks for
            # them, and holding a third party's contact details to answer a
            # question nobody asked is the failure this project reports.
            extra=extra,
        )])


def split_name(host: str) -> tuple:
    """Split a .np name into the label and the extension the form expects."""
    host = host.strip().rstrip(".").lower()
    for extension in EXTENSIONS:
        if host.endswith(extension):
            label = host[: -len(extension)]
            # The form takes one label. A deeper name is somebody's subdomain
            # and has no registration of its own.
            if label and "." not in label:
                return label, extension
            return "", ""
    return "", ""


def csrf_token(page: str) -> str:
    """The Laravel token from the form, found by splitting rather than a pattern."""
    for marker in ('name="_token" value="', "name='_token' value='",
                   'name="_token" content="'):
        if marker in page:
            tail = page.split(marker, 1)[1]
            token = tail.split(marker[-1], 1)[0]
            token = safety.remove_control(token).strip()
            if 0 < len(token) <= 128 and token.isalnum():
                return token
    if 'name="csrf-token" content="' in page:
        tail = page.split('name="csrf-token" content="', 1)[1]
        token = safety.remove_control(tail.split('"', 1)[0]).strip()
        if 0 < len(token) <= 128 and token.isalnum():
            return token
    return ""


LABELS = {
    "domain name": "domain",
    "first registered date": "registered",
    "primary name server": "primary_ns",
    "secondary name server": "secondary_ns",
    # Who registered a lookalike is the answer to IR-01, and a company is not
    # a person, so this one is kept. The registry labels it as a company; if it
    # ever holds an individual's name that is the registry's labelling and not
    # a reason to collect the field.
    "company name": "registrant_org",
    # Named so normalise.minimise drops them and records that it did. The
    # record is evidence that a registration exists; its contacts are a third
    # party's details that no requirement asks for.
    "registrant email": "registrant_email",
    "administrative email": "admin_email",
    "technical email": "tech_email",
    "contact person": "registrant_name",
    "telephone": "registrant_phone",
    "address": "registrant_address",
}

# The form prints these for a field it holds nothing for. Storing one would
# make "NULL" look like an answer.
EMPTY_VALUES = {"null", "n/a", "na", "-", "--", "none", "nil"}


def parse_record(page: str) -> dict:
    """Pull the labelled fields out of the record page.

    The label and the value sit in separate table cells, so each lands on its
    own line and a value is the line after its label. Reading them as
    "label: value" on one line found nothing, which is why the first version of
    this connector reported every record as undated.

    Bounded, and by splitting on the labels rather than matching a pattern
    against untrusted markup.
    """
    lines = [line.strip() for line in strip_tags(page).splitlines()
             if line.strip()]
    fields: dict = {}
    for index, line in enumerate(lines[:400]):
        if not line.endswith(":"):
            continue
        key = LABELS.get(line.rstrip(":").strip().lower())
        if not key or key in fields:
            continue
        if index + 1 >= len(lines):
            continue
        value = lines[index + 1]
        # The next line being a label of its own means this field was empty.
        if value.endswith(":"):
            continue
        value = safety.remove_control(unescape(value)).strip()[:120]
        if value and value.lower() not in EMPTY_VALUES:
            fields[key] = value

    registered = fields.get("registered", "")
    if registered:
        fields.update(age_fields(registered))
    return fields


def unescape(value: str) -> str:
    """The few entities this page uses, resolved without pulling in a parser."""
    for entity, char in (("&nbsp;", " "), ("&amp;", "&"), ("&lt;", "<"),
                         ("&gt;", ">"), ("&quot;", '"'), ("&#39;", "'")):
        value = value.replace(entity, char)
    return value


def age_fields(registered: str) -> dict:
    """Normalise the date, holding the migration timestamp as a floor.

    Every domain that existed at migration carries one shared value. Treating
    it as a registration date would make a dozen unrelated domains look like
    they were registered in the same second, and would give each of them an age
    that is wrong in the one direction that matters.
    """
    if registered.strip().startswith(MIGRATION_SENTINEL):
        return {
            "registered": "",
            "registered_floor": MIGRATION_FLOOR,
            "registered_note": ("the registry's migration timestamp, so the "
                                "domain existed on or before this date and its "
                                "true registration date is not published"),
        }
    return {"registered": registered}


def strip_tags(page: str) -> str:
    """Markup out, text in, with one newline per element boundary."""
    out = []
    depth = 0
    for char in page[:2 * 1024 * 1024]:
        if char == "<":
            depth += 1
            out.append("\n")
        elif char == ">":
            depth = max(0, depth - 1)
        elif depth == 0:
            out.append(char)
    return "".join(out)
