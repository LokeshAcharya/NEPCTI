"""Writes the sample data the tests use when the real data is not present.

Every host here is made up and ends in .example, a name reserved for
documentation, so none of it can be mistaken for a finding.

    python tests/fixtures/make_samples.py
"""
import csv
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))

from nepcti.prose.suppress import digest  # noqa: E402

# host, keyword, sector, first seen, page title, priority, label ("" = reviewed,
# not suspicious; None = not reviewed)
CANDIDATES = [
    ("samplebank-kyc.example", "samplebank", "commercial_bank", "2026-01-05T09:00:00", "Sample Bank KYC Update", "6", "phishing"),
    ("login-samplepay.example", "samplepay", "payment", "2026-01-06T10:30:00", "Login", "4", "suspicious"),
    ("samplepay99.example", "samplepay", "payment", "2026-01-07T11:15:00", "Sample Pay 99 Casino", "5", "brand_abuse"),
    ("samplebank-card.example", "samplebank", "commercial_bank", "2026-01-08T12:45:00", "", "1", "benign_parked"),
    ("samplebank-fans.example", "samplebank", "commercial_bank", "2026-01-09T08:20:00", "Fan page", "0", ""),
    ("samplefinance.example", "samplefinance", "microfinance", "2026-01-10T14:05:00", "Sample Finance GmbH", "0", None),
]

QUERIES = [
    ("urlscan", "samplebank", "ok", 4), ("urlscan", "samplepay", "ok", 2),
    ("urlscan", "samplefinance", "ok", 1),
    ("crtsh_api", "samplebank", "ok", 1),
    ("crtsh_api", "samplepay", "ok_zero_canary_verified", 0),
    ("crtsh_api", "samplefinance", "error", 0),
]

# Popular domains, and infrastructure that is never an indicator.
POPULAR = ["google.com", "github.com", "t.me", "vercel.app", "jimdofree.com",
           "netlify.app", "dpdns.org", "esewa.com.np", "facebook.com",
           "youtube.com", "wikipedia.org", "cloudflare.com"]
INFRASTRUCTURE = ["8.8.8.8", "8.8.4.4", "1.1.1.1", "dns.google",
                  "one.one.one.one", "bit.ly"]


def write_csv(path, fields, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(fields)
        writer.writerows(rows)


def main():
    run = HERE / "sample_research" / "automated_arm_out"
    write_csv(run / "candidates_enriched.csv",
              ["host", "brand_keywords", "sector", "sources", "first_seen",
               "example_url", "page_title", "ip", "priority", "label"],
              [(host, keyword, sector, "urlscan", seen, f"https://{host}/",
                title, "192.0.2.10", priority, "")
               for host, keyword, sector, seen, title, priority, _ in CANDIDATES])
    write_csv(run / "labeling_sheet_labeled.csv",
              ["host", "label", "label_source", "label_confidence"],
              [(row[0], row[6], "sample", "high") for row in CANDIDATES
               if row[6] is not None])
    write_csv(run / "query_log.csv",
              ["source", "query", "status", "n_rows"], QUERIES)

    out = HERE / "sample_suppression"
    out.mkdir(exist_ok=True)
    for name, values in (("tranco", POPULAR), ("warninglists", INFRASTRUCTURE)):
        (out / f"{name}.bin").write_bytes(b"".join(sorted(digest(v) for v in values)))
    (out / "names.json").write_text(json.dumps(
        {"tranco.bin": POPULAR, "warninglists.bin": INFRASTRUCTURE}, indent=2) + "\n",
        encoding="utf-8")


if __name__ == "__main__":
    main()
