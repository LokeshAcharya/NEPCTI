# Security

## Reporting a problem

Please report a vulnerability privately through this repository's **Security**
tab, not in a public issue. If that option is not shown, open an issue that asks
for a contact and leaves out the details.

## How NepCTI protects itself

Every name it handles may have been chosen by an attacker, so input is treated
as hostile.

- **It never visits a suspicious site.** It looks at the name and at what public
  sources already recorded.
- **Nothing is blocked without a person.** Official domains can never be written
  to a block list. If one reaches that point, no file is written at all.
- **Names are checked twice,** before they are stored and before they are
  written, and each output format has its own escaping.
- **The console** needs a password (stored with scrypt), signs you out after 30
  minutes without activity, locks after five wrong passwords, and accepts
  requests only from its own pages and its own address.
- **The API is read-only.** No token can confirm, trust or change anything.
- **Personal data is dropped.** The text and author of a post are not stored.
- **Dark web collection is off by default.** It goes only through Tor, skips
  addresses on Ahmia's banned list, and never submits a form.

## Running it safely

- Keep `config/credentials.json` and the `data` folder private. Git ignores
  both. On Windows, run `secure-files.ps1` to block other accounts.
- The console listens only on your own computer. To share it, put it behind a
  proxy that provides HTTPS, then start it with
  `nepcti serve --host <address> --behind-tls --allow-host <name>`.
  Without `--behind-tls` it refuses to start on another address.
- The database is not encrypted. Use disk encryption on a laptop.
