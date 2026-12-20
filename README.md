# Samba Config Security Auditor

Offline security audit of an `smb.conf` **you own**. It never connects to a
Samba server or any network, never runs `smbd`/`smbclient`/`testparm`, and
needs no credentials — it only reads the text you paste, upload, or point
the CLI at. Secret-looking values are redacted and the raw config is never
stored (only a summary + findings in SQLite history).

> ⚠️ Only audit Samba config you own or have written permission to test.
> This is a defensive, offline tool: it cannot scan, probe or log in to
> any server.

## What it checks

- **Protocol:** SMB1 (`server min protocol = NT1` or below, client min
  protocol, `server max protocol` caps), SMB2_02 floors.
- **Guest / anonymous:** `map to guest`, `guest ok`/`public` per share,
  guest-writable shares, `guest only`, `guest account = root`,
  `restrict anonymous`, `null passwords`.
- **Signing & encryption:** `server signing = mandatory`, client signing,
  `smb encrypt = required` (global and per-share), SMB3 algorithms.
- **Authentication:** `security` mode (share/server/user/domain/ads),
  `ntlm auth` (NTLMv1 vs `ntlmv2-only` vs disabled), `lanman auth`,
  `raw ntlmv2 auth`, client plaintext/LM/NTLMv2 auth, SPNEGO,
  `encrypt passwords`, `passdb backend`, `kerberos method`,
  `invalid users = root`, username/password level.
- **Shares:** writable shares without `valid users`, `valid users`
  everyone/root, `admin users`, `force user root` / privileged
  `force group`, `create mask`/`directory mask` (and force modes) that
  are world-writable or world-accessible, sensitive paths (`/`, `/etc`,
  `/home`, writable web roots), `browsable`, `[homes]` exposure,
  `[printers]`/`[print$]` (writable print$), missing path, write list,
  `nt acl support`, `dos filemode`, `hide dot files`, audit VFS
  (`full_audit`), `max connections`, share command hooks.
- **Server:** `wide links` / `follow symlinks` / `unix extensions` /
  `allow insecure wide links`, `interfaces` + `bind interfaces only`,
  `hosts allow`/`hosts deny`, NetBIOS (139) / `smb ports`, WINS, DNS
  proxy, logging (`log level`, syslog), `deadtime`,
  `max smbd processes`, `load printers`, script hooks, `include` files,
  unparseable lines.

The parser understands smb.conf syntax: `[section]` headers,
`key = value`, `#`/`;` comments, line continuations, case-insensitive
keys, and Samba synonyms (`public` = `guest ok`, `read only` is the
inverse of `writable`, `browseable`, `create mode`, `allow hosts`, …).

Score is 0–100 with a grade (A–F); every finding has a severity, why it
matters, redacted evidence, and a concrete fix.

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py
# open http://127.0.0.1:3131
```

Try the built-in **good / mixed / bad** demos, or paste/upload your own
`smb.conf`. History is kept in `samba_audits.db`; each audit can be
downloaded as a Markdown report.

## CLI

```bash
python cli.py --list-demos
python cli.py --demo good
python cli.py --file /path/to/smb.conf --out report.md
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## License

MIT — Copyright (c) 2026 KADIM Mohamed

![KADIM Mohamed signature](static/signature.svg)

BY: KADIM Mohamed
