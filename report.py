"""Markdown report export."""

def to_markdown(audit):
    lines = [f"# Samba Config Security Audit — {audit.get('name', '')}", "",
             f"**Score:** {audit.get('score')}/100  **Grade:** {audit.get('grade')}",
             "",
             "> Offline analysis of smb.conf text only — no Samba server "
             "was contacted. Only audit config you own or have written "
             "permission to test. Secret values are redacted.", "",
             "## Config summary", ""]
    cfg = audit.get("config") or {}
    for k, v in cfg.items():
        lines.append(f"- **{k}:** `{v}`")
    lines += ["", "## Findings", ""]
    if not audit.get("findings"):
        lines.append("No findings. This Samba config looks good.")
    for f in audit.get("findings", []):
        lines += [f"### [{f['severity'].upper()}] {f['title']}", "",
                  f"**ID:** `{f.get('id', '')}`", "",
                  f.get("why", ""), "",
                  f"**Evidence:** `{f.get('evidence', '')}`", "",
                  f"**Fix:** {f['fix']}", ""]
    lines += ["---", "", "BY: KADIM Mohamed", ""]
    return "\n".join(lines)
