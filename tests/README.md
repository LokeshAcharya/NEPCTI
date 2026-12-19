# Tests and their sample data

Run everything with `python -m pytest -q`.

The original research findings are not published. Where a test only needs data of
the right shape, it uses the small sample files here instead. **The sample sites
are made up.** They end in `.example`, a name reserved for documentation, and
they are never loaded into your own database.

## Sample collection run

`fixtures/sample_research/`, used by `test_connectors_core.py`

| Made-up site | Label | Why it is there |
|---|---|---|
| `samplebank-kyc.example` | phishing | a name that copies a bank and asks for details |
| `login-samplepay.example` | suspicious | a login page nobody could confirm |
| `samplepay99.example` | brand abuse | a casino using a payment brand |
| `samplebank-card.example` | parked | a lookalike with no content |
| `samplebank-fans.example` | blank | reviewed and found not suspicious |
| `samplefinance.example` | none | collected but never reviewed |

`query_log.csv` records six searches: four that worked, one that was truly empty
and one that failed. The tests check that these stay different results.

## Sample lists of well-known sites

`fixtures/sample_suppression/`, used by `test_prose_stage3.py` and
`test_prose_regressions.py`

Real, harmless names such as `google.com` and `8.8.8.8`, which should never be
reported as threats. `names.json` shows every entry, because the `.bin` files
hold only digests. Run `nepcti prose fetch-data` to test against the full lists.

## Changing the samples

Edit `fixtures/make_samples.py`, then run `python tests/fixtures/make_samples.py`.

## Skipped tests

`python -m pytest -q -rs` prints the reason for each one. "research data not
found" means the test checks the original findings, which are not included.
