"""Offline Samba (smb.conf) configuration security auditor.

Audits ``smb.conf`` text that you own. It NEVER connects to a Samba server
or to any network, never runs ``smbd``/``smbclient``/``testparm`` and needs
no credentials: analysis is purely local, on the text you provide, using
only the Python standard library (a tolerant INI reader for smb.conf
syntax: ``[section]`` headers, ``key = value`` lines, ``#``/``;`` comments,
line continuations, case-insensitive keys and Samba's many synonyms).

Secret-looking values are redacted from every finding's evidence, and the
raw config is never stored by this tool -- only a summary and the findings.
"""
import re

SEVERITY_POINTS = {"critical": 20, "high": 12, "medium": 6, "low": 2,
                   "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3,
                  "info": 4}

# Samba protocol dialects, weakest first (smb.conf(5) "server min protocol").
PROTOCOL_RANK = {
    "CORE": 0, "COREPLUS": 1, "LANMAN1": 2, "LANMAN2": 3, "NT1": 4,
    "SMB2": 5, "SMB2_02": 5, "SMB2_10": 6, "SMB2_22": 7, "SMB2_24": 8,
    "SMB3": 11, "SMB3_00": 9, "SMB3_02": 10, "SMB3_10": 11,
    "SMB3_11": 12,
}
SMB1_RANK = PROTOCOL_RANK["NT1"]          # NT1 and below == SMB1 era
SMB2_02_RANK = PROTOCOL_RANK["SMB2_02"]
SMB2_10_RANK = PROTOCOL_RANK["SMB2_10"]

TRUE_VALUES = {"yes", "true", "1", "on"}
FALSE_VALUES = {"no", "false", "0", "off"}

# Synonym -> canonical key. Keys are normalised first (lower-case, runs of
# whitespace collapsed). Samba accepts all of these spellings.
SYNONYMS = {
    "public": "guest ok",
    "only guest": "guest only",
    "writeable": "writable",
    "write ok": "writable",
    "browseable": "browsable",
    "create mode": "create mask",
    "directory mode": "directory mask",
    "directory": "path",
    "allow hosts": "hosts allow",
    "deny hosts": "hosts deny",
    "min protocol": "server min protocol",
    "max protocol": "server max protocol",
    "protocol": "server max protocol",
    "server smb encrypt": "smb encrypt",
    "smb3 encryption": "smb encrypt",
    "use spnego": "client use spnego",
    "debug level": "log level",
    "allow insecure wide links": "allow insecure wide links",
    "veto oplock files": "veto oplock files",
    "force create mode": "force create mode",
    "force directory mode": "force directory mode",
    "username": "valid users",
    "user": "valid users",
    "users": "valid users",
    "group": "force group",
    "comment": "comment",
    "volume": "comment",
    "locking": "locking",
    "oplocks": "oplocks",
}
# "read only" is the inverted synonym of "writable"; handled in the parser.
INVERTED = {"read only": "writable"}

SENSITIVE_PATHS = {
    "/": "critical", "/etc": "critical", "/root": "critical",
    "/home": "high", "/var": "high", "/usr": "high", "/boot": "high",
    "/var/www": "medium", "/srv/www": "medium", "/tmp": "medium",
}
WEB_ROOT_HINTS = ("/var/www", "public_html", "htdocs", "/srv/www",
                  "/usr/share/nginx/html", "wwwroot")
SCRIPT_KEYS = ("add user script", "delete user script", "add group script",
               "delete group script", "add machine script",
               "username map script", "passwd program", "message command",
               "panic action", "root preexec", "preexec", "postexec",
               "root postexec", "magic script")
SPECIAL_SHARES = {"homes", "printers", "print$", "ipc$", "global"}


def redact(text):
    if not text:
        return ""
    out = str(text)
    out = re.sub(r"(?i)\b(pwd|password|passwd|secret|api[_-]?key|"
                 r"access[_-]?token)\b\s*[:=]\s*\S+",
                 r"\1=[REDACTED]", out)
    return " ".join(out.split())[:220]


def grade_for(score):
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def norm_key(key):
    k = " ".join(str(key).strip().lower().split())
    return SYNONYMS.get(k, k)


def parse_bool(value):
    """Return True/False for Samba booleans, else None."""
    if value is None:
        return None
    v = str(value).strip().lower()
    if v in TRUE_VALUES:
        return True
    if v in FALSE_VALUES:
        return False
    return None


def parse_config(text):
    """Tolerant smb.conf parser. Returns (sections, errors).

    ``sections`` maps lower-cased section name -> dict of canonical key ->
    raw string value (last occurrence wins, as in Samba). The original
    section spelling is kept under the ``_name`` key of each section dict.
    """
    sections = {}
    errors = []
    if text is None:
        return sections, ["empty input"]
    # Join backslash line continuations first.
    joined = re.sub(r"\\\r?\n", " ", str(text))
    current = None
    for lineno, raw in enumerate(joined.splitlines(), 1):
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("["):
            m = re.match(r"\[\s*([^\]]+?)\s*\]\s*$", line)
            if not m:
                errors.append(f"line {lineno}: malformed section header")
                current = None
                continue
            name = m.group(1).strip()
            current = name.lower()
            if current not in sections:
                sections[current] = {"_name": name}
            continue
        if "=" not in line:
            errors.append(f"line {lineno}: no '=' in {redact(line)!r}")
            continue
        key, _, value = line.partition("=")
        key = " ".join(key.strip().lower().split())
        value = value.strip()
        # Strip a trailing comment only when clearly separated, and never
        # inside a path-like value without spaces before the marker.
        if current is None:
            errors.append(f"line {lineno}: setting outside any section")
            continue
        if key in INVERTED:
            b = parse_bool(value)
            canon = INVERTED[key]
            if b is None:
                sections[current][canon] = value
            else:
                sections[current][canon] = "no" if b else "yes"
            continue
        sections[current][norm_key(key)] = value
    return sections, errors


def _get(section, key, default=None):
    if not section:
        return default
    return section.get(key, default)


def _bool(section, key, default=None):
    b = parse_bool(_get(section, key))
    return default if b is None else b


def _int(section, key, default=None):
    v = _get(section, key)
    if v is None:
        return default
    m = re.match(r"\s*(-?\d+)", str(v))
    return int(m.group(1)) if m else default


def _words(value):
    if not value:
        return []
    return [w for w in re.split(r"[\s,]+", str(value).strip()) if w]


def _protocol_rank(value):
    if not value:
        return None
    v = str(value).strip().upper().replace("-", "_").replace(" ", "_")
    v = v.replace("SMB2.02", "SMB2_02").replace("SMB2.10", "SMB2_10")
    v = v.replace("SMB3.00", "SMB3_00").replace("SMB3.02", "SMB3_02")
    v = v.replace("SMB3.10", "SMB3_10").replace("SMB3.11", "SMB3_11")
    return PROTOCOL_RANK.get(v)


def _mask(value):
    """Parse an octal mask like 0777 / 777 / 0o777. None if unparseable."""
    if value is None:
        return None
    v = str(value).strip()
    try:
        return int(v, 8)
    except ValueError:
        return None


class _Findings:
    def __init__(self):
        self.items = []

    def add(self, fid, severity, title, why, evidence, fix):
        self.items.append({
            "id": fid, "severity": severity, "title": title,
            "why": why, "evidence": redact(evidence), "fix": fix,
        })


def _check_global(g, shares, f):
    # --- protocol dialects / SMB1 -------------------------------------
    smin = _get(g, "server min protocol")
    rank = _protocol_rank(smin)
    if smin is None:
        f.add("server-min-protocol-unset", "low",
              "server min protocol is not set explicitly",
              "Modern Samba defaults to SMB2_02, but an explicit floor "
              "stops a future downgrade or an old package re-enabling SMB1.",
              "(absent)",
              "Set 'server min protocol = SMB2_10' (or SMB3_00) in [global].")
    elif rank is None:
        f.add("server-min-protocol-unknown", "medium",
              f"Unrecognised server min protocol '{smin}'",
              "An unknown dialect name may be ignored by Samba, leaving "
              "the effective floor unclear.",
              f"server min protocol = {smin}",
              "Use a valid dialect: SMB2_10, SMB3_00 or higher.")
    elif rank <= SMB1_RANK:
        f.add("smb1-server-enabled", "critical",
              "SMB1 is enabled (server min protocol at or below NT1)",
              "SMB1 has no encryption or modern signing and is the "
              "protocol abused by EternalBlue/WannaCry-style worms.",
              f"server min protocol = {smin}",
              "Set 'server min protocol = SMB2_10' or higher and remove "
              "any NT1/LANMAN value.")
    elif rank <= SMB2_02_RANK:
        f.add("server-min-protocol-smb202", "medium",
              "Server still accepts SMB2_02 (Vista-era dialect)",
              "SMB2_02 lacks the stronger signing/encryption features of "
              "SMB 2.1+ and keeps very old clients in scope.",
              f"server min protocol = {smin}",
              "Raise to 'server min protocol = SMB2_10' or SMB3_00.")
    cmin = _get(g, "client min protocol")
    crank = _protocol_rank(cmin)
    if cmin is not None and crank is not None and crank <= SMB1_RANK:
        f.add("smb1-client-enabled", "high",
              "Client tools may negotiate SMB1 (client min protocol)",
              "smbclient and friends can be downgraded to SMB1 by a rogue "
              "server, exposing credentials to relay/capture.",
              f"client min protocol = {cmin}",
              "Set 'client min protocol = SMB2_10' or higher.")
    smax = _get(g, "server max protocol")
    mrank = _protocol_rank(smax)
    if smax is not None and mrank is not None and mrank <= SMB1_RANK:
        f.add("server-max-protocol-smb1", "critical",
              "Server max protocol caps the server at SMB1",
              "Every client is forced onto the obsolete, unsigned, "
              "unencrypted SMB1 dialect.",
              f"server max protocol = {smax}",
              "Remove the cap or set 'server max protocol = SMB3_11'.")
    elif smax is not None and mrank is not None and mrank <= SMB2_02_RANK:
        f.add("server-max-protocol-old", "medium",
              "Server max protocol prevents SMB3",
              "Capping at SMB2_02 disables SMB3 encryption and secure "
              "dialect negotiation.",
              f"server max protocol = {smax}",
              "Set 'server max protocol = SMB3_11' (the modern default).")

    # --- authentication mode ------------------------------------------
    security = (_get(g, "security") or "").strip().lower()
    if security == "share":
        f.add("security-share", "critical",
              "security = share (removed, password-per-share mode)",
              "Share-level security has no per-user identity, so access "
              "control and auditing are effectively meaningless.",
              "security = share",
              "Use 'security = user' (or domain/ads with a realm).")
    elif security == "server":
        f.add("security-server", "medium",
              "security = server delegates passwords to another server",
              "Pass-through authentication forwards credentials and is "
              "deprecated in favour of domain membership.",
              "security = server",
              "Use 'security = user', or join a domain ('security = ads').")
    elif security and security not in ("user", "domain", "ads"):
        f.add("security-unknown", "medium",
              f"Unrecognised security mode '{security}'",
              "An unknown mode may fall back to a weaker default.",
              f"security = {security}",
              "Use user, domain or ads.")
    if security == "ads" and not _get(g, "realm"):
        f.add("ads-no-realm", "medium",
              "security = ads without a realm",
              "Kerberos/AD authentication needs the realm; without it "
              "Samba may fall back to weaker NTLM paths.",
              "security = ads (no realm)",
              "Set 'realm = YOUR.DOMAIN' and join the domain properly.")
    if _bool(g, "encrypt passwords") is False:
        f.add("encrypt-passwords-no", "critical",
              "encrypt passwords = no (plaintext passwords)",
              "Clients would send passwords in clear text over the wire.",
              "encrypt passwords = no",
              "Set 'encrypt passwords = yes' (the default) and remove "
              "any plaintext-password registry hacks on clients.")
    if _bool(g, "null passwords") is True:
        f.add("null-passwords", "critical",
              "null passwords = yes allows empty passwords",
              "Accounts with empty passwords can be logged into by "
              "anyone who knows/guesses the username.",
              "null passwords = yes",
              "Set 'null passwords = no' and set real passwords.")
    guest_account = (_get(g, "guest account") or "").strip().lower()
    if guest_account in ("root", "administrator", "admin"):
        f.add("guest-account-root", "critical",
              f"Guest connections run as '{guest_account}'",
              "Anonymous access mapped onto a privileged account gives "
              "unauthenticated users root-equivalent file access.",
              f"guest account = {guest_account}",
              "Use an unprivileged account such as 'nobody'.")
    map_guest = (_get(g, "map to guest") or "").strip().lower()
    if map_guest in ("bad user", "bad password", "bad uid"):
        f.add("map-to-guest", "high",
              f"map to guest = {map_guest} silently downgrades logons",
              "Failed or unknown logons become guest sessions instead of "
              "being rejected, hiding attacks and granting share access.",
              f"map to guest = {map_guest}",
              "Set 'map to guest = Never' unless a public share truly "
              "requires it.")
    restrict = _int(g, "restrict anonymous")
    if restrict is None:
        f.add("restrict-anonymous-unset", "medium",
              "restrict anonymous is not set (default 0)",
              "Anonymous users can enumerate users, groups and shares "
              "over IPC$, aiding targeted attacks.",
              "(absent; Samba default is 0)",
              "Set 'restrict anonymous = 2'.")
    elif restrict == 0:
        f.add("restrict-anonymous-0", "medium",
              "restrict anonymous = 0 allows anonymous enumeration",
              "Anyone can list users/groups/shares without logging on.",
              "restrict anonymous = 0",
              "Set 'restrict anonymous = 2'.")
    elif restrict == 1:
        f.add("restrict-anonymous-1", "low",
              "restrict anonymous = 1 only partly restricts enumeration",
              "Level 2 blocks anonymous IPC$ access entirely and is the "
              "recommended setting for non-AD file servers.",
              "restrict anonymous = 1",
              "Set 'restrict anonymous = 2' if clients allow it.")
    invalid = _words(_get(g, "invalid users"))
    if not any(u.lower().lstrip("@+") == "root" for u in invalid):
        f.add("invalid-users-no-root", "low",
              "root is not in global invalid users",
              "Blocking root SMB logons removes the most valuable "
              "brute-force target; admins should use named accounts.",
              f"invalid users = {_get(g, 'invalid users') or '(absent)'}",
              "Add 'invalid users = root' in [global].")
    for key in ("username level", "password level"):
        lvl = _int(g, key)
        if lvl and lvl > 0:
            f.add(f"{key.replace(' ', '-')}-set", "low",
                  f"{key} = {lvl} accepts case-mangled credentials",
                  "Case-insensitive username/password guessing widens "
                  "the brute-force search space that succeeds.",
                  f"{key} = {lvl}",
                  f"Set '{key} = 0' (the default).")

    # --- NTLM / legacy auth -------------------------------------------
    ntlm = (_get(g, "ntlm auth") or "").strip().lower()
    if ntlm in ("yes", "enabled", "true", "on"):
        f.add("ntlm-auth-enabled", "medium",
              "ntlm auth is fully enabled (NTLMv1 allowed)",
              "NTLMv1 responses are trivially crackable/relayable; "
              "NTLMv2-only or Kerberos-only is far safer.",
              f"ntlm auth = {ntlm}",
              "Set 'ntlm auth = ntlmv2-only', or 'disabled' if all "
              "clients use Kerberos.")
    elif ntlm == "":
        f.add("ntlm-auth-unset", "low",
              "ntlm auth is not restricted explicitly",
              "Depending on the Samba version the default may still "
              "accept NTLMv1; pin it down explicitly.",
              "(absent)",
              "Set 'ntlm auth = ntlmv2-only' or 'disabled'.")
    if _bool(g, "lanman auth") is True:
        f.add("lanman-auth", "critical",
              "lanman auth = yes enables LM password hashes",
              "LM hashes are unsalted, split into 7-character halves "
              "and crack in seconds.",
              "lanman auth = yes",
              "Set 'lanman auth = no' and force password changes.")
    if _bool(g, "raw ntlmv2 auth") is True:
        f.add("raw-ntlmv2-auth", "medium",
              "raw ntlmv2 auth = yes weakens NTLMv2",
              "Raw NTLMv2 skips the session-key protections that make "
              "NTLMv2 relay-resistant.",
              "raw ntlmv2 auth = yes",
              "Set 'raw ntlmv2 auth = no' (the default).")
    if _bool(g, "client plaintext auth") is True:
        f.add("client-plaintext-auth", "high",
              "client plaintext auth = yes sends clear-text passwords",
              "Samba client tools would reveal passwords to any server "
              "that asks.",
              "client plaintext auth = yes",
              "Set 'client plaintext auth = no'.")
    if _bool(g, "client lanman auth") is True:
        f.add("client-lanman-auth", "high",
              "client lanman auth = yes enables LM responses",
              "Client tools will answer with crackable LM hashes.",
              "client lanman auth = yes",
              "Set 'client lanman auth = no'.")
    if _bool(g, "client ntlmv2 auth") is False:
        f.add("client-ntlmv2-auth-no", "medium",
              "client ntlmv2 auth = no forces weaker client auth",
              "Without NTLMv2 the client falls back to NTLMv1/LM.",
              "client ntlmv2 auth = no",
              "Set 'client ntlmv2 auth = yes'.")
    if _bool(g, "client use spnego") is False:
        f.add("spnego-disabled", "low",
              "SPNEGO is disabled for client authentication",
              "Without SPNEGO, Kerberos negotiation is skipped and "
              "NTLM fallback is more likely.",
              "client use spnego = no",
              "Remove the setting or set 'client use spnego = yes'.")
    passdb = (_get(g, "passdb backend") or "").strip().lower()
    if passdb.startswith("smbpasswd"):
        f.add("passdb-smbpasswd", "medium",
              "passdb backend = smbpasswd is the legacy flat file",
              "smbpasswd has no account policy, lockout or replication "
              "support and is easy to mishandle.",
              f"passdb backend = {passdb}",
              "Migrate to tdbsam (small) or ldapsam/AD (larger).")
    kerb = (_get(g, "kerberos method") or "").strip().lower()
    if security == "ads" and kerb in ("", "secrets only"):
        f.add("kerberos-method-weak", "low",
              "Kerberos keytab is not used on an AD member",
              "'secrets and keytab' keeps a system keytab so other "
              "services can verify tickets without the machine password "
              "being the only copy.",
              f"kerberos method = {kerb or '(absent)'}",
              "Set 'kerberos method = secrets and keytab'.")

    # --- signing & encryption -----------------------------------------
    signing = (_get(g, "server signing") or "").strip().lower()
    if signing in ("disabled", "off", "no"):
        f.add("server-signing-disabled", "critical",
              "SMB signing is disabled on the server",
              "Unsigned SMB can be tampered with / relayed by a "
              "man-in-the-middle (the classic NTLM relay enabler).",
              f"server signing = {signing}",
              "Set 'server signing = mandatory'.")
    elif signing != "mandatory":
        f.add("server-signing-not-mandatory", "medium",
              "SMB signing is not mandatory on the server",
              "Optional signing ('auto'/'default') lets an attacker "
              "negotiate it away and relay credentials.",
              f"server signing = {signing or '(absent)'}",
              "Set 'server signing = mandatory'.")
    csigning = (_get(g, "client signing") or "").strip().lower()
    if csigning in ("disabled", "off", "no"):
        f.add("client-signing-disabled", "medium",
              "SMB signing is disabled for client tools",
              "Unsigned client sessions can be relayed/tampered with.",
              f"client signing = {csigning}",
              "Set 'client signing = mandatory'.")
    encrypt = (_get(g, "smb encrypt") or "").strip().lower()
    if encrypt in ("off", "disabled", "no"):
        f.add("smb-encrypt-off", "high",
              "SMB encryption is turned off",
              "File contents and metadata cross the network in clear "
              "text, readable by any passive observer.",
              f"smb encrypt = {encrypt}",
              "Set 'smb encrypt = required' in [global] (SMB3 clients).")
    elif encrypt in ("required", "mandatory"):
        pass
    elif encrypt in ("desired", "auto", "if_required"):
        f.add("smb-encrypt-desired", "low",
              "SMB encryption is only 'desired', not required",
              "Clients that don't request encryption still get clear-"
              "text sessions; an attacker can force a downgrade.",
              f"smb encrypt = {encrypt}",
              "Set 'smb encrypt = required' once clients support SMB3.")
    else:
        f.add("smb-encrypt-unset", "medium",
              "smb encrypt is not set to required",
              "Without an explicit requirement, sessions may run "
              "unencrypted depending on client and Samba version.",
              f"smb encrypt = {encrypt or '(absent)'}",
              "Set 'smb encrypt = required' in [global].")
    algos = (_get(g, "smb3 encryption algorithms") or "").lower()
    if algos and "aes-128-ccm" in algos and "gcm" not in algos:
        f.add("smb3-encryption-ccm-only", "low",
              "Only AES-128-CCM SMB3 encryption is offered",
              "AES-GCM (SMB 3.1.1) is faster and preferred; CCM-only "
              "may push clients to weaker/no encryption.",
              f"smb3 encryption algorithms = {algos}",
              "Offer 'AES-256-GCM AES-128-GCM' first.")

    # --- network exposure ---------------------------------------------
    interfaces = _get(g, "interfaces")
    bind_only = _bool(g, "bind interfaces only")
    if interfaces and any(w in ("0.0.0.0", "*", "0.0.0.0/0")
                          for w in _words(interfaces)):
        f.add("interfaces-wildcard", "medium",
              "interfaces includes a wildcard address",
              "Samba listens on every interface, including any future "
              "untrusted network the host joins.",
              f"interfaces = {interfaces}",
              "List only the trusted LAN interface/address.")
    if bind_only is not True:
        f.add("bind-interfaces-only-no", "low",
              "bind interfaces only is not enabled",
              "Samba may listen on interfaces you did not intend "
              "(VPNs, containers, new NICs).",
              f"bind interfaces only = {_get(g, 'bind interfaces only') or '(absent)'}",
              "Set 'interfaces = <lan>' plus 'bind interfaces only = yes'.")
    hosts_allow = _get(g, "hosts allow")
    if hosts_allow:
        broad = [w for w in _words(hosts_allow)
                 if w.lower() in ("all", "0.0.0.0/0", "::/0", "*")]
        if broad:
            f.add("hosts-allow-all", "high",
                  "hosts allow permits every address",
                  "The IP allow-list is effectively disabled, so any "
                  "host that can route to the server may try to log on.",
                  f"hosts allow = {hosts_allow}",
                  "Restrict to your LAN, e.g. 'hosts allow = 192.168.1.0/24'.")
    else:
        f.add("hosts-allow-absent", "low",
              "No hosts allow restriction in [global]",
              "Any host that can reach TCP 445 may attempt logons; an "
              "allow-list is cheap defence in depth.",
              "(absent)",
              "Add e.g. 'hosts allow = 192.168.1.0/24 127.0.0.1'.")
    ports = _words(_get(g, "smb ports"))
    if _bool(g, "disable netbios") is not True or "139" in ports:
        f.add("netbios-enabled", "low",
              "NetBIOS session service (TCP 139) appears enabled",
              "NetBIOS name/session services add legacy attack surface "
              "and information disclosure; modern SMB uses 445 only.",
              f"disable netbios = {_get(g, 'disable netbios') or '(absent)'}"
              f"; smb ports = {_get(g, 'smb ports') or '(absent)'}",
              "Set 'disable netbios = yes' and 'smb ports = 445'.")
    if _bool(g, "wins support") is True:
        f.add("wins-support", "low",
              "WINS server support is enabled",
              "WINS/NetBIOS name resolution is unauthenticated and "
              "spoofable (Responder-style attacks).",
              "wins support = yes",
              "Disable WINS; use DNS for name resolution.")
    if _bool(g, "dns proxy") is True:
        f.add("dns-proxy", "low",
              "dns proxy = yes forwards NetBIOS lookups to DNS",
              "Legacy name-resolution proxying widens spoofing surface.",
              "dns proxy = yes",
              "Set 'dns proxy = no'.")

    # --- symlinks / unix extensions -----------------------------------
    wide = _bool(g, "wide links")
    unix_ext = _bool(g, "unix extensions")
    if _bool(g, "allow insecure wide links") is True:
        f.add("allow-insecure-wide-links", "critical",
              "allow insecure wide links = yes",
              "This deliberately re-opens the symlink-escape hole that "
              "lets share users read/write anywhere on the filesystem.",
              "allow insecure wide links = yes",
              "Remove it; keep wide links and unix extensions off.")
    if wide is True and unix_ext is True:
        f.add("wide-links-unix-extensions", "critical",
              "wide links + unix extensions allow symlink escapes",
              "Authenticated users can plant symlinks pointing outside "
              "the share (e.g. /etc) and Samba will follow them.",
              "wide links = yes; unix extensions = yes",
              "Set 'wide links = no' and 'unix extensions = no'.")
    elif wide is True:
        f.add("wide-links-yes", "high",
              "wide links = yes follows symlinks outside shares",
              "A symlink inside a share can expose files anywhere the "
              "Samba user can read.",
              "wide links = yes",
              "Set 'wide links = no' (the default).")
    if _bool(g, "follow symlinks") is True and wide is True:
        f.add("follow-symlinks-wide", "medium",
              "follow symlinks + wide links both enabled",
              "Combined, any symlink in a share is followed, including "
              "targets outside the share root.",
              "follow symlinks = yes; wide links = yes",
              "Disable wide links at minimum.")

    # --- logging / auditing -------------------------------------------
    log_level = _int(g, "log level")
    if log_level is None or log_level == 0:
        f.add("log-level-low", "low",
              "Logging is minimal (log level 0 / unset)",
              "With almost no logs you cannot reconstruct who accessed "
              "what after an incident.",
              f"log level = {_get(g, 'log level') or '(absent)'}",
              "Set 'log level = 1' (or use full_audit VFS per share).")
    elif log_level > 3:
        f.add("log-level-high", "low",
              f"log level = {log_level} is very verbose",
              "Debug logs can contain sensitive filenames/credentials "
              "material and fill disks (log-based DoS).",
              f"log level = {log_level}",
              "Use 'log level = 1' in production; raise temporarily only.")
    if _bool(g, "syslog only") is True and not _get(g, "log file"):
        f.add("syslog-only", "info",
              "Logs go to syslog only",
              "Fine if syslog is collected centrally; otherwise Samba "
              "logs are easily lost in rotation.",
              "syslog only = yes",
              "Ensure central log collection, or add a log file.")
    deadtime = _int(g, "deadtime")
    if not deadtime:
        f.add("deadtime-unset", "low",
              "deadtime is 0/unset (idle sessions never dropped)",
              "Idle authenticated sessions stay open indefinitely, "
              "holding locks and a hijackable session.",
              f"deadtime = {_get(g, 'deadtime') or '(absent)'}",
              "Set e.g. 'deadtime = 15' (minutes).")
    if not _int(g, "max smbd processes"):
        f.add("max-smbd-processes-unset", "info",
              "max smbd processes is unlimited",
              "A connection flood can exhaust memory/processes; a cap "
              "bounds the blast radius.",
              f"max smbd processes = {_get(g, 'max smbd processes') or '(absent)'}",
              "Set e.g. 'max smbd processes = 100' sized to your users.")
    if _bool(g, "load printers") is True:
        f.add("load-printers", "low",
              "load printers = yes auto-shares every printer",
              "Printer shares (and print$ drivers) are a classic "
              "privilege-escalation and info-leak surface.",
              "load printers = yes",
              "Set 'load printers = no' unless this is a print server.")
    for key in SCRIPT_KEYS:
        if key in g and g[key]:
            sev = "medium" if key in ("message command", "magic script",
                                      "root preexec") else "info"
            f.add(f"script-{key.replace(' ', '-')}", sev,
                  f"'{key}' runs an external command",
                  "Command hooks run with high privilege; make sure the "
                  "script path is root-owned and not user-writable.",
                  f"{key} = {g[key]}",
                  "Audit the script's ownership/permissions, or remove it.")
    if _get(g, "include"):
        f.add("include-directive", "info",
              "An include file is referenced but was not audited",
              "Settings in the included file can override everything "
              "checked here.",
              f"include = {_get(g, 'include')}",
              "Audit the included file too (paste it together).")
    if _bool(g, "obey pam restrictions") is False:
        f.add("obey-pam-restrictions-no", "low",
              "obey pam restrictions = no",
              "PAM account/session restrictions (expiry, time limits) "
              "are bypassed for SMB logons.",
              "obey pam restrictions = no",
              "Set 'obey pam restrictions = yes' if PAM is in use.")


def _check_share(name, s, g, f):
    label = s.get("_name", name)
    guest = _bool(s, "guest ok", False)
    guest_only = _bool(s, "guest only", False)
    writable = _bool(s, "writable", False)
    valid = _words(_get(s, "valid users"))
    path = (_get(s, "path") or "").strip()
    browsable = _bool(s, "browsable")

    if _bool(s, "available") is False:
        f.add(f"share-unavailable-{name}", "info",
              f"Share [{label}] is marked unavailable",
              "Unavailable shares are refused; listed for completeness.",
              f"[{label}] available = no",
              "Remove the share if it is no longer needed.")
        return
    if guest_only:
        f.add(f"guest-only-{name}", "high",
              f"Share [{label}] forces guest-only access",
              "Every connection is anonymous, so there is no identity, "
              "accountability or per-user ACL.",
              f"[{label}] guest only = yes",
              "Remove 'guest only' and require authenticated users.")
    if guest:
        f.add(f"guest-ok-{name}", "high",
              f"Share [{label}] allows guest (anonymous) access",
              "Anyone on the network can connect without credentials.",
              f"[{label}] guest ok = yes",
              "Set 'guest ok = no' and list 'valid users'.")
        if writable:
            f.add(f"guest-writable-{name}", "critical",
                  f"Share [{label}] is anonymously writable",
                  "Unauthenticated users can drop files (malware staging, "
                  "ransomware, storage abuse) with no accountability.",
                  f"[{label}] guest ok = yes; writable = yes",
                  "Never combine guest access with write access.")
    if name == "homes":
        if browsable is True:
            f.add("homes-browsable", "high",
                  "[homes] is browsable, exposing every username",
                  "Browsable homes enumerate all account names to anyone "
                  "who can list shares.",
                  "[homes] browsable = yes",
                  "Set 'browsable = no' in [homes].")
        if valid and not any(v in ("%S", "%D%w%S") for v in valid):
            f.add("homes-valid-users", "medium",
                  "[homes] valid users is not restricted to %S",
                  "Without 'valid users = %S' users may reach other "
                  "people's home directories.",
                  f"[homes] valid users = {' '.join(valid)}",
                  "Set 'valid users = %S' in [homes].")
        elif not valid:
            f.add("homes-no-valid-users", "low",
                  "[homes] has no valid users = %S restriction",
                  "Explicitly pinning homes to their owner prevents "
                  "cross-user home access if defaults change.",
                  "[homes] (no valid users)",
                  "Add 'valid users = %S' and 'browsable = no'.")
    if name in ("printers", "print$"):
        f.add(f"printer-share-{name}", "medium" if name == "print$" else "low",
              f"Printer share [{label}] is present",
              "print$ holds printer drivers; writable print$ has been "
              "used for privilege escalation (PrintNightmare class).",
              f"[{label}] present",
              "Remove printer shares unless this is a print server; "
              "never make print$ writable by non-admins.")
        if writable and name == "print$":
            f.add("print-dollar-writable", "critical",
                  "[print$] is writable",
                  "Users who can write printer drivers can get code "
                  "executed as SYSTEM on Windows clients that install them.",
                  "[print$] writable = yes",
                  "Set 'read only = yes' and restrict write list to admins.")
    if name not in SPECIAL_SHARES:
        if not path:
            f.add(f"share-no-path-{name}", "medium",
                  f"Share [{label}] has no path",
                  "A share without a path falls back to defaults that "
                  "may expose an unintended directory.",
                  f"[{label}] (no path)",
                  "Set an explicit 'path = /srv/samba/...'.")
        if not valid and not guest:
            f.add(f"share-no-valid-users-{name}", "medium",
                  f"Share [{label}] has no valid users restriction",
                  "Any authenticated account (including service/low-"
                  "privilege ones) can access this share.",
                  f"[{label}] (no valid users)",
                  "Add 'valid users = @group' with the intended group.")
    if valid:
        lowered = [v.lower() for v in valid]
        if any(v in ("everyone", "@everyone", "*", "guest", "nobody")
               for v in lowered):
            f.add(f"valid-users-everyone-{name}", "high",
                  f"Share [{label}] valid users includes everyone/guest",
                  "The allow-list admits effectively anybody, defeating "
                  "the point of authentication.",
                  f"[{label}] valid users = {' '.join(valid)}",
                  "List specific users/groups only.")
        if any(v.lstrip("@+") == "root" for v in lowered):
            f.add(f"valid-users-root-{name}", "medium",
                  f"Share [{label}] explicitly allows root",
                  "Root SMB access makes credential theft catastrophic.",
                  f"[{label}] valid users = {' '.join(valid)}",
                  "Remove root; use named admin accounts.")
    if writable and not valid and name not in SPECIAL_SHARES and not guest:
        f.add(f"writable-unrestricted-{name}", "high",
              f"Share [{label}] is writable with no valid users",
              "Every authenticated user can write/delete files here.",
              f"[{label}] writable = yes (no valid users)",
              "Restrict with 'valid users' or set 'read only = yes'.")
    write_list = _words(_get(s, "write list"))
    if any(w.lower() in ("everyone", "@everyone", "*") for w in write_list):
        f.add(f"write-list-everyone-{name}", "high",
              f"Share [{label}] write list includes everyone",
              "Write access is granted to all authenticated users.",
              f"[{label}] write list = {' '.join(write_list)}",
              "Limit the write list to the owning group.")
    admin_users = _words(_get(s, "admin users"))
    if admin_users:
        sev = "critical" if any(a.lower().lstrip("@+") == "root"
                                for a in admin_users) else "high"
        f.add(f"admin-users-{name}", sev,
              f"Share [{label}] has admin users (root-equivalent)",
              "Admin users bypass file permissions on this share and "
              "operate as root for file operations.",
              f"[{label}] admin users = {' '.join(admin_users)}",
              "Remove 'admin users'; use ACLs/groups instead.")
    force_user = (_get(s, "force user") or "").strip().lower()
    if force_user == "root":
        f.add(f"force-user-root-{name}", "critical",
              f"Share [{label}] forces file access as root",
              "Every file operation runs as root, so any share user can "
              "overwrite system files reachable via the share.",
              f"[{label}] force user = root",
              "Force a dedicated unprivileged service account instead.")
    elif force_user:
        f.add(f"force-user-{name}", "low",
              f"Share [{label}] forces a single user identity",
              "Forced identity removes per-user accountability in file "
              "ownership and logs.",
              f"[{label}] force user = {force_user}",
              "Prefer group ownership + create/directory masks.")
    force_group = (_get(s, "force group") or "").strip().lower()
    if force_group in ("root", "wheel", "admin", "sudo"):
        f.add(f"force-group-privileged-{name}", "medium",
              f"Share [{label}] forces privileged group '{force_group}'",
              "New files inherit a privileged group, widening who can "
              "read/modify them.",
              f"[{label}] force group = {force_group}",
              "Force a dedicated share group instead.")
    # masks
    for key, kind in (("create mask", "file"), ("directory mask", "directory"),
                      ("force create mode", "file"),
                      ("force directory mode", "directory")):
        m = _mask(_get(s, key))
        if m is None:
            continue
        if m & 0o002:
            f.add(f"{key.replace(' ', '-')}-world-writable-{name}", "high",
                  f"Share [{label}] {key} {_get(s, key)} is world-writable",
                  f"New {kind}s are writable by every local user, not "
                  "just share users.",
                  f"[{label}] {key} = {_get(s, key)}",
                  f"Use '{key} = 0660' (files) / '0770' (directories).")
        elif m & 0o007 and key in ("create mask", "directory mask"):
            f.add(f"{key.replace(' ', '-')}-world-access-{name}", "medium",
                  f"Share [{label}] {key} {_get(s, key)} grants world access",
                  f"New {kind}s are accessible to every local account.",
                  f"[{label}] {key} = {_get(s, key)}",
                  f"Use '{key} = 0660' / '0770' for team shares.")
    if path:
        norm = path.rstrip("/") or "/"
        sev = SENSITIVE_PATHS.get(norm)
        if sev:
            f.add(f"sensitive-path-{name}", sev,
                  f"Share [{label}] exposes sensitive path {path}",
                  "Sharing system/home roots over SMB exposes far more "
                  "than a dedicated data directory.",
                  f"[{label}] path = {path}",
                  "Share a dedicated directory, e.g. /srv/samba/<name>.")
        elif any(h in path for h in WEB_ROOT_HINTS) and writable:
            f.add(f"web-root-writable-{name}", "high",
                  f"Share [{label}] is a writable web root",
                  "SMB write access to a web root is a direct route to "
                  "uploading web shells.",
                  f"[{label}] path = {path}; writable = yes",
                  "Separate SMB data from web content; make it read-only.")
    if browsable is True and name not in SPECIAL_SHARES:
        f.add(f"browsable-{name}", "low",
              f"Share [{label}] is browsable",
              "Browsable shares advertise their existence (and often "
              "their purpose) to anyone listing the server.",
              f"[{label}] browsable = yes",
              "Set 'browsable = no' for non-public shares.")
    share_encrypt = (_get(s, "smb encrypt") or "").strip().lower()
    if share_encrypt in ("off", "disabled", "no"):
        f.add(f"share-encrypt-off-{name}", "high",
              f"Share [{label}] disables SMB encryption",
              "This share's traffic crosses the network in clear text "
              "even if [global] requires encryption elsewhere.",
              f"[{label}] smb encrypt = {share_encrypt}",
              "Set 'smb encrypt = required' on the share.")
    if _bool(s, "wide links") is True:
        f.add(f"share-wide-links-{name}", "high",
              f"Share [{label}] enables wide links",
              "Symlinks in this share can point outside it and Samba "
              "will follow them.",
              f"[{label}] wide links = yes",
              "Set 'wide links = no' on the share.")
    if _bool(s, "nt acl support") is False:
        f.add(f"nt-acl-support-no-{name}", "medium",
              f"Share [{label}] disables NT ACL support",
              "Windows ACLs are ignored, so permission checks fall back "
              "to coarse Unix modes only.",
              f"[{label}] nt acl support = no",
              "Leave 'nt acl support = yes' (the default).")
    if _bool(s, "dos filemode") is True:
        f.add(f"dos-filemode-{name}", "medium",
              f"Share [{label}] allows DOS filemode changes",
              "Users with write access can change permissions on files "
              "they don't own.",
              f"[{label}] dos filemode = yes",
              "Set 'dos filemode = no'.")
    if _bool(s, "hide dot files") is False:
        f.add(f"hide-dot-files-no-{name}", "low",
              f"Share [{label}] shows dot files",
              "Dot files (.ssh, .config, .env) become visible/copyable "
              "over SMB if they exist under the share.",
              f"[{label}] hide dot files = no",
              "Leave 'hide dot files = yes' (the default).")
    vfs = (_get(s, "vfs objects") or "").lower()
    if writable and name not in SPECIAL_SHARES and "full_audit" not in vfs \
            and "audit" not in vfs:
        f.add(f"no-audit-vfs-{name}", "low",
              f"Writable share [{label}] has no audit VFS module",
              "Without full_audit there is no per-file record of who "
              "created/changed/deleted what.",
              f"[{label}] vfs objects = {_get(s, 'vfs objects') or '(absent)'}",
              "Add 'vfs objects = full_audit' with success/failure ops.")
    if writable and not _int(s, "max connections") \
            and name not in SPECIAL_SHARES:
        f.add(f"max-connections-unset-{name}", "info",
              f"Share [{label}] has no max connections cap",
              "Unlimited connections to a writable share aid resource "
              "exhaustion; a cap is cheap insurance.",
              f"[{label}] (no max connections)",
              "Set e.g. 'max connections = 50'.")
    for key in ("preexec", "root preexec", "postexec", "root postexec",
                "magic script"):
        if s.get(key):
            sev = "medium" if key.startswith("root") else "low"
            f.add(f"share-script-{key.replace(' ', '-')}-{name}", sev,
                  f"Share [{label}] runs '{key}' command",
                  "Share hooks execute on connect/disconnect, root "
                  "variants as root; the script must be root-owned.",
                  f"[{label}] {key} = {s[key]}",
                  "Audit script ownership/permissions or remove it.")
    hosts_allow = _get(s, "hosts allow")
    if hosts_allow and any(w.lower() in ("all", "0.0.0.0/0", "::/0")
                           for w in _words(hosts_allow)):
        f.add(f"share-hosts-allow-all-{name}", "high",
              f"Share [{label}] hosts allow permits every address",
              "The per-share IP allow-list is effectively disabled.",
              f"[{label}] hosts allow = {hosts_allow}",
              "Restrict to your LAN subnet.")


def audit_text(text, name="My Samba config"):
    """Audit smb.conf text. Returns a result dict (never stores raw text)."""
    if text is None or not str(text).strip():
        raise ValueError("empty config text")
    sections, errors = parse_config(text)
    if not sections:
        raise ValueError("no [section] found — is this an smb.conf?")
    f = _Findings()
    g = sections.get("global")
    shares = {k: v for k, v in sections.items() if k != "global"}
    if g is None:
        f.add("no-global-section", "medium",
              "No [global] section",
              "Without [global], protocol floor, signing, encryption "
              "and authentication all fall back to version defaults.",
              "(no [global] section)",
              "Add a [global] section with the hardened settings.")
        g = {}
    for err in errors[:10]:
        f.add("parse-error", "low", "Unparseable config line",
              "Samba may ignore or misread this line, so the effective "
              "config can differ from what you think it is.",
              err, "Fix the line so 'testparm' parses it cleanly.")
    _check_global(g, shares, f)
    for sname, s in shares.items():
        _check_share(sname, s, g, f)
    if not shares:
        f.add("no-shares", "info", "No shares defined",
              "Only [global] was found; nothing is shared yet.",
              "(no share sections)",
              "Add shares with valid users and restrictive masks.")
    findings = sorted(f.items,
                      key=lambda x: (SEVERITY_ORDER[x["severity"]],
                                     x["id"]))
    score = max(0, 100 - sum(SEVERITY_POINTS[x["severity"]]
                             for x in findings))
    guest_shares = [s.get("_name", k) for k, s in shares.items()
                    if _bool(s, "guest ok", False)]
    writable_shares = [s.get("_name", k) for k, s in shares.items()
                       if _bool(s, "writable", False)]
    config = {
        "workgroup": _get(g, "workgroup") or "(unset)",
        "security": _get(g, "security") or "(default: user)",
        "server min protocol": _get(g, "server min protocol") or "(unset)",
        "server max protocol": _get(g, "server max protocol") or "(default)",
        "server signing": _get(g, "server signing") or "(unset)",
        "smb encrypt": _get(g, "smb encrypt") or "(unset)",
        "shares": ", ".join(s.get("_name", k) for k, s in shares.items())
                  or "(none)",
        "share count": len(shares),
        "guest shares": ", ".join(guest_shares) or "(none)",
        "writable shares": ", ".join(writable_shares) or "(none)",
        "parse errors": len(errors),
    }
    return {"name": name, "score": score, "grade": grade_for(score),
            "findings": findings, "config": config, "demo_key": None}
