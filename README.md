# NepCTI

NepCTI finds websites that imitate Nepal's banks, microfinance institutions and
payment services. It collects names from public sources, explains why each one
looks suspicious, lets a person confirm or reject it, and then writes block
lists for DNS servers, proxies, mail gateways, SIEMs and MISP.

Nothing is blocked until a person confirms it.

![Checking a name in the NepCTI console](docs/check.png)

## What it does

1. **Ask.** You switch on questions, such as "Is someone preparing to
   impersonate us?". Twelve are included as YAML files.
2. **Collect.** It searches certificate logs, DNS, urlscan.io, OpenPhish,
   registration data, Google Play, Reddit, public Telegram channels and
   ransomware leak sites. Most need no key.
3. **Check.** Rules flag lookalike names and give a one-sentence reason. A small
   machine learning model helps order the list. It can raise an alert but can
   never block.
4. **Decide.** An analyst confirms or rejects each name in a web console. Every
   decision is logged.
5. **Share.** Confirmed names are written as files for BIND, Unbound, dnsmasq,
   Squid, Postfix, Rspamd, Wazuh, Splunk, Elastic, Sigma, MISP and STIX.

## Install

You need [Python](https://www.python.org/downloads/) 3.10 or newer and
[Git](https://git-scm.com/downloads). NepCTI was last tested on Windows 11 with
Python 3.13.

**Windows (PowerShell)**

```powershell
git clone https://github.com/LokeshAcharya/NEPCTI.git
cd NEPCTI
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[all]"
```

If PowerShell refuses to run `Activate.ps1`, run this first and try again:
`Set-ExecutionPolicy -Scope Process Bypass`

**Linux or macOS**

```bash
git clone https://github.com/LokeshAcharya/NEPCTI.git
cd NEPCTI
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[all]"
```

Keep the `-e`: NepCTI reads its settings from this folder.

## Set up, once

```
nepcti init
nepcti ingest
nepcti asset --load-sample
nepcti requirement --load requirements/nepal-financial
nepcti requirement --enable IR-01
nepcti prose fetch-data
nepcti passwd --user analyst
```

In order, these create the database, load the list of Nepali institutions, load
the twelve questions, switch on the first one, download public lists of
well-known sites and banned dark web addresses (about 10 MB), and set your
console password (at least 12 characters).

On Windows, also run `.\secure-files.ps1`. It stops other accounts on the
computer from reading your database and keys.

## Use it

Check one name. This needs no internet connection and never visits the site:

```
nepcti verdict nabil-kyc-verify.example
```

```
  action        BLOCK
  R08  brand_plus_lure              block
       combines the brand keyword 'nabil' with the lure term 'kyc'
```

Collect for ten minutes, check what was found, and list what needs a decision:

```
nepcti run --due --minutes 10
nepcti enrich
nepcti queue
```

Open the web console, then go to <http://127.0.0.1:8787> and sign in:

```
nepcti serve
```

Write the files for your other systems into `data/out`:

```
nepcti emit
```

`nepcti --help` lists every command.

## Sources

`nepcti source` shows which sources are ready. To add a key or switch on an
optional source, copy `config/credentials.example.json` to
`config/credentials.json` and fill in the parts you need. Git ignores that file.
Never share it.

| Source | What it needs |
|---|---|
| crt.sh, DNS, urlscan.io, OpenPhish, RDAP, .np registry | nothing |
| RansomLook, Reddit, Telegram, OnionLand | nothing |
| Google Play | included in the `[all]` install |
| ransomware.live | a free key |
| New domain list (whoisds) | its address in the settings file |
| SearXNG web search | your own [SearXNG](https://docs.searxng.org/) with JSON output on |
| Onion services | [Tor](https://www.torproject.org/) running on port 9050 |
| Have I Been Pwned | a paid key |

## Use it for your own institution

The included list covers 20 commercial banks, 51 microfinance institutions, 5
payment services and Nepal Rastra Bank. To watch your own, edit
`sample-data/nepal_targets.csv` before `nepcti ingest`. Each row has a name,
its official domains and the words people know it by. Use `;` between several
values. Then remove `expected_counts` from `config/nepcti.json`, because it
checks the original list.

To ask a different question, copy a file in `requirements/nepal-financial/`,
change it, and upload it on the Questions screen.

## Tests

```
pip install -e ".[dev]"
python -m pytest -q
```

Expect about 890 tests to pass and about 280 to be skipped. The skipped ones
need research findings that are not published, because they name sites that were
never reported to the institutions involved. Tests that can run on sample data
do, and [tests/README.md](tests/README.md) shows exactly what that data is.

## If something goes wrong

| Problem | What to do |
|---|---|
| `nepcti` is not recognised | Activate `.venv` again, as in Install |
| A run finds nothing | crt.sh is often overloaded. `nepcti run` says which sources did not answer, so wait and run it again |
| The account is locked | Five wrong passwords lock it for 15 minutes. `nepcti passwd --user analyst` unlocks it |
| "This console does not answer to that address" | Use `127.0.0.1` or `localhost`. For another name, see `nepcti serve --help` |
| QR code reading does not work on Linux | Install the system package `libzbar0` |

## Limits

- A suggested `block` is a reason to look, not proof. Confirm a name before
  you act on it.
- On a small set of Nepali examples the model was weak at finding brand abuse
  that is not phishing, so it only orders the list. The rules do the flagging.
- It only sees names that public sources have seen.
- The console is made to run on your own computer. Read
  [SECURITY.md](SECURITY.md) before making it reachable by others.

Use it for defence, and only on names you have a reason to check.

## Licence

Copyright (c) 2026 Lokesh Acharya. Released under the [MIT License](LICENSE):
you may use, change and share NepCTI, as long as you keep the copyright notice.
It comes with no warranty.
