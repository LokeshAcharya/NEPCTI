"""Sharing formats: STIX 2.1 and a MISP feed.

This is the part that answers a conclusion in the thesis. Most microfinance
institutions cannot run a threat intelligence platform, so the useful thing is
not to tell them to install MISP. It is to publish a feed that somebody else's
MISP, or a sector body, can subscribe to with a URL.

A MISP feed is only three kinds of file in a directory: a manifest naming the
events, one JSON file per event, and a hashes file so an instance can check
whether it already holds an attribute. Serving that directory over HTTP is
enough for another organisation to pull from it.
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import uuid

from .. import safety
from . import BLOCK

NAMESPACE = uuid.UUID("5b0b2f3e-6c2a-4f1a-9b7b-1f5c4a9d2e30")
ORG_NAME = "NepCTI"
ORG_UUID = str(uuid.uuid5(NAMESPACE, "org"))
IDENTITY_UUID = f"identity--{uuid.uuid5(NAMESPACE, 'identity')}"

TLP = {"block": "tlp:amber", "alert": "tlp:green"}

ATTACK = {
    "phishing": "T1566",
    "suspicious": "T1566",
    "brand_abuse": "T1583.001",
    "lookalike": "T1583.001",
    "watchlist": "T1583.001",
    "phishing_other_target": "T1566",
}


def _stable_uuid(kind: str, value: str) -> str:
    return str(uuid.uuid5(NAMESPACE, f"{kind}:{value}"))


def _stamp() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def stix_bundle(entries) -> str:
    """A STIX 2.1 bundle of domain-name indicators.

    Identifiers are derived from the hostname, so re-publishing the same name
    produces the same identifier and a consumer updates rather than duplicates.
    """
    created = _stamp()
    objects = [{
        "type": "identity",
        "spec_version": "2.1",
        "id": IDENTITY_UUID,
        "created": created,
        "modified": created,
        "name": ORG_NAME,
        "identity_class": "organization",
        "description": "Phishing indicators for Nepal's banking and "
                       "microfinance sectors, produced by analyst review.",
    }]

    for entry in entries:
        host = safety.require_hostname(entry.host)
        indicator_id = f"indicator--{_stable_uuid('indicator', host)}"
        labels = [entry.label or "indicator"]
        if entry.action == BLOCK:
            labels.append("analyst-confirmed")
        else:
            labels.append("under-review")
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": indicator_id,
            "created_by_ref": IDENTITY_UUID,
            "created": created,
            "modified": created,
            "name": host,
            "description": safety.strip_control(entry.reason)[:500],
            "indicator_types": ["domain-watchlist"],
            "pattern": "[domain-name:value = '%s']" % host,
            "pattern_type": "stix",
            "pattern_version": "2.1",
            "valid_from": entry.first_seen or created,
            "confidence": {"high": 85, "medium": 50, "low": 20}.get(
                entry.confidence, 50
            ),
            "labels": labels,
            "object_marking_refs": [],
            "x_nepcti_action": entry.action,
            "x_nepcti_source": entry.source,
            "x_mitre_attack": ATTACK.get(entry.label, "T1566"),
        })

    return json.dumps({
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }, indent=2, sort_keys=True) + "\n"


def _misp_attribute(entry) -> dict:
    host = safety.require_hostname(entry.host)
    return {
        "uuid": _stable_uuid("attribute", host),
        "type": "hostname",
        "category": "Network activity",
        "to_ids": entry.action == BLOCK,
        "value": host,
        "comment": safety.strip_control(entry.reason)[:400],
        "timestamp": str(int(dt.datetime.now().timestamp())),
        "Tag": [
            {"name": TLP[entry.action]},
            {"name": f'misp-galaxy:mitre-attack-pattern="{ATTACK.get(entry.label, "T1566")}"'},
            {"name": f"nepcti:source={entry.source or 'unknown'}"},
        ],
    }


def misp_feed(entries) -> dict:
    """Build a MISP feed as {relative path: file contents}.

    Grouped into one event per label, which is how a consumer wants it: a
    subscriber can take the phishing event and leave the watchlist.
    """
    groups = {}
    for entry in entries:
        groups.setdefault(entry.label or "indicator", []).append(entry)

    today = dt.date.today().isoformat()
    timestamp = str(int(dt.datetime.now().timestamp()))
    manifest = {}
    files = {}
    hash_rows = []

    for label, members in sorted(groups.items()):
        event_uuid = _stable_uuid("event", label)
        info = f"NepCTI {label.replace('_', ' ')} indicators for Nepal's financial sector"
        attributes = [_misp_attribute(entry) for entry in members]
        confirmed = any(entry.action == BLOCK for entry in members)

        event = {
            "Event": {
                "uuid": event_uuid,
                "info": info,
                "date": today,
                "published": False,
                "analysis": "1",
                "threat_level_id": "2" if confirmed else "3",
                "timestamp": timestamp,
                "Orgc": {"name": ORG_NAME, "uuid": ORG_UUID},
                "Tag": [
                    {"name": TLP["block" if confirmed else "alert"]},
                    {"name": "type:OSINT"},
                    {"name": f"nepcti:label={label}"},
                ],
                "Attribute": attributes,
            }
        }
        files[f"{event_uuid}.json"] = json.dumps(event, indent=2, sort_keys=True) + "\n"
        manifest[event_uuid] = {
            "info": info,
            "date": today,
            "analysis": "1",
            "threat_level_id": "2" if confirmed else "3",
            "timestamp": timestamp,
            "Orgc": {"name": ORG_NAME, "uuid": ORG_UUID},
            "Tag": event["Event"]["Tag"],
        }
        for attribute in attributes:
            digest = hashlib.sha256(attribute["value"].encode("utf-8")).hexdigest()
            hash_rows.append((digest, event_uuid))

    files["manifest.json"] = json.dumps(manifest, indent=2, sort_keys=True) + "\n"

    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    for digest, event_uuid in sorted(hash_rows):
        writer.writerow([digest, event_uuid])
    files["hashes.csv"] = buffer.getvalue()

    files["README.txt"] = "\n".join([
        "A MISP feed. Serve this directory over HTTP and add it in MISP under",
        "Sync Actions, Feeds, with Input Source set to Network and Source",
        "Format set to MISP Feed.",
        "",
        "Nothing here is published to any community. to_ids is true only on",
        "attributes an analyst confirmed, so a subscriber inherits the same",
        "distinction this tool makes: confirmed names are safe to act on, the",
        "rest are for review.",
        "",
        f"Generated {dt.datetime.now().replace(microsecond=0).isoformat()}.",
        "",
    ])
    return files
