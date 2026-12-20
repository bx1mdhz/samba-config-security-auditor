"""Tests for the Samba config security auditor (offline only)."""
import io
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import cli
import db as dbmod
from app import create_app
from checker import (audit_text, grade_for, norm_key, parse_bool,
                     parse_config, redact)
from demo_data import DEMO_CONFIGS, GOOD, run_demo
from report import to_markdown


def ids(result):
    return {f["id"] for f in result["findings"]}


def audit(text, name="t"):
    return audit_text(text, name)


def mutated(old, new, base=GOOD):
    assert old in base, old
    return audit(base.replace(old, new))


# --- parser ---------------------------------------------------------------

def test_parse_sections_and_keys():
    sections, errors = parse_config("[global]\n workgroup = OFFICE\n"
                                    "[team]\n path = /srv/team\n")
    assert errors == []
    assert sections["global"]["workgroup"] == "OFFICE"
    assert sections["team"]["path"] == "/srv/team"
    assert sections["team"]["_name"] == "team"


def test_parse_case_insensitive():
    sections, _ = parse_config("[GLOBAL]\nServer Min Protocol = NT1\n")
    assert sections["global"]["server min protocol"] == "NT1"


def test_parse_comments_and_blank_lines():
    sections, errors = parse_config("# comment\n; another\n\n[global]\n"
                                    "  # inline section comment\n"
                                    "  workgroup = X\n")
    assert errors == []
    assert sections["global"]["workgroup"] == "X"


def test_parse_line_continuation():
    sections, _ = parse_config("[global]\n hosts allow = 192.168.1.0/24 \\\n"
                               " 127.0.0.1\n")
    assert "127.0.0.1" in sections["global"]["hosts allow"]


def test_parse_synonyms():
    sections, _ = parse_config("[s]\n public = yes\n browseable = no\n"
                               " create mode = 0660\n directory = /srv/x\n")
    s = sections["s"]
    assert s["guest ok"] == "yes"
    assert s["browsable"] == "no"
    assert s["create mask"] == "0660"
    assert s["path"] == "/srv/x"


def test_parse_read_only_inverted():
    sections, _ = parse_config("[s]\n read only = yes\n")
    assert sections["s"]["writable"] == "no"
    sections, _ = parse_config("[s]\n read only = no\n")
    assert sections["s"]["writable"] == "yes"


def test_parse_writable_synonyms():
    for key in ("writable", "writeable", "write ok"):
        sections, _ = parse_config(f"[s]\n {key} = yes\n")
        assert sections["s"]["writable"] == "yes", key


def test_parse_last_value_wins():
    sections, _ = parse_config("[global]\n workgroup = A\n workgroup = B\n")
    assert sections["global"]["workgroup"] == "B"


def test_parse_read_only_after_writable_wins():
    sections, _ = parse_config("[s]\n writable = yes\n read only = yes\n")
    assert sections["s"]["writable"] == "no"


def test_parse_duplicate_section_merges():
    sections, _ = parse_config("[global]\n workgroup = A\n"
                               "[global]\n security = user\n")
    assert sections["global"]["workgroup"] == "A"
    assert sections["global"]["security"] == "user"


def test_parse_errors_reported():
    _, errors = parse_config("workgroup = X\n[global]\nnot a setting\n")
    assert len(errors) == 2


def test_parse_malformed_section():
    _, errors = parse_config("[global\n workgroup = X\n")
    assert errors


def test_parse_empty():
    sections, errors = parse_config("")
    assert sections == {}


def test_parse_value_with_equals():
    sections, _ = parse_config("[s]\n comment = a = b\n")
    assert sections["s"]["comment"] == "a = b"


@pytest.mark.parametrize("value,expected", [
    ("yes", True), ("YES", True), ("true", True), ("1", True),
    ("on", True), ("no", False), ("false", False), ("0", False),
    ("off", False), ("maybe", None), (None, None), ("", None),
])
def test_parse_bool(value, expected):
    assert parse_bool(value) is expected


def test_norm_key_synonyms():
    assert norm_key("Public") == "guest ok"
    assert norm_key("allow   hosts") == "hosts allow"
    assert norm_key("min protocol") == "server min protocol"
    assert norm_key("server smb encrypt") == "smb encrypt"


def test_redact_password():
    assert "hunter2" not in redact("password = hunter2 rest")
    assert "[REDACTED]" in redact("secret=abc123")


@pytest.mark.parametrize("score,grade", [
    (100, "A"), (90, "A"), (89, "B"), (75, "B"), (74, "C"), (60, "C"),
    (59, "D"), (40, "D"), (39, "F"), (0, "F"),
])
def test_grade_for(score, grade):
    assert grade_for(score) == grade


# --- demos ----------------------------------------------------------------

def test_demo_good_is_clean():
    r = run_demo("good")
    assert r["score"] == 100 and r["grade"] == "A" and r["findings"] == []


def test_demo_mixed_midrange():
    r = run_demo("mixed")
    assert 30 <= r["score"] <= 70
    assert "map-to-guest" in ids(r)


def test_demo_bad_is_zero():
    r = run_demo("bad")
    assert r["score"] == 0 and r["grade"] == "F"
    assert len(r["findings"]) >= 40


def test_demo_unknown():
    assert run_demo("nope") is None


def test_demo_keys():
    assert set(DEMO_CONFIGS) == {"good", "mixed", "bad"}


def test_demo_ordering():
    scores = [run_demo(k)["score"] for k in ("good", "mixed", "bad")]
    assert scores == sorted(scores, reverse=True)


# --- protocol checks ------------------------------------------------------

@pytest.mark.parametrize("proto", ["NT1", "LANMAN2", "LANMAN1", "CORE"])
def test_smb1_server_min_critical(proto):
    r = mutated("server min protocol = SMB2_10",
                f"server min protocol = {proto}")
    f = [x for x in r["findings"] if x["id"] == "smb1-server-enabled"]
    assert f and f[0]["severity"] == "critical"


def test_smb202_min_medium():
    r = mutated("server min protocol = SMB2_10",
                "server min protocol = SMB2_02")
    assert "server-min-protocol-smb202" in ids(r)


@pytest.mark.parametrize("proto", ["SMB2_10", "SMB3_00", "SMB3_11", "SMB3"])
def test_modern_min_protocol_ok(proto):
    r = mutated("server min protocol = SMB2_10",
                f"server min protocol = {proto}")
    assert not any("min-protocol" in i or "smb1" in i for i in ids(r))


def test_min_protocol_unset_low():
    r = mutated("   server min protocol = SMB2_10\n", "")
    assert "server-min-protocol-unset" in ids(r)


def test_min_protocol_unknown():
    r = mutated("server min protocol = SMB2_10",
                "server min protocol = SMB9")
    assert "server-min-protocol-unknown" in ids(r)


def test_client_min_nt1_high():
    r = mutated("client min protocol = SMB2_10",
                "client min protocol = NT1")
    assert "smb1-client-enabled" in ids(r)


def test_server_max_nt1_critical():
    r = mutated("server max protocol = SMB3_11",
                "server max protocol = NT1")
    assert "server-max-protocol-smb1" in ids(r)


def test_server_max_smb202_medium():
    r = mutated("server max protocol = SMB3_11",
                "server max protocol = SMB2_02")
    assert "server-max-protocol-old" in ids(r)


def test_protocol_synonym_min():
    r = audit(GOOD.replace("server min protocol", "min protocol")
              .replace("SMB2_10", "NT1", 1))
    assert "smb1-server-enabled" in ids(r)


# --- auth / guest ---------------------------------------------------------

def test_security_share_critical():
    r = mutated("security = user", "security = share")
    assert "security-share" in ids(r)


def test_security_server_medium():
    r = mutated("security = user", "security = server")
    assert "security-server" in ids(r)


def test_security_ads_no_realm():
    r = mutated("security = user", "security = ads")
    assert "ads-no-realm" in ids(r)


def test_security_ads_with_realm_ok():
    r = mutated("security = user", "security = ads\n   realm = EXAMPLE.COM\n"
                "   kerberos method = secrets and keytab")
    assert "ads-no-realm" not in ids(r)
    assert "kerberos-method-weak" not in ids(r)


def test_encrypt_passwords_no():
    r = mutated("encrypt passwords = yes", "encrypt passwords = no")
    assert "encrypt-passwords-no" in ids(r)


def test_null_passwords():
    r = mutated("null passwords = no", "null passwords = yes")
    assert "null-passwords" in ids(r)


def test_guest_account_root():
    r = mutated("guest account = nobody", "guest account = root")
    assert "guest-account-root" in ids(r)


@pytest.mark.parametrize("mode", ["Bad User", "Bad Password", "Bad Uid"])
def test_map_to_guest(mode):
    r = mutated("map to guest = Never", f"map to guest = {mode}")
    assert "map-to-guest" in ids(r)


@pytest.mark.parametrize("value,fid", [
    ("0", "restrict-anonymous-0"), ("1", "restrict-anonymous-1"),
])
def test_restrict_anonymous(value, fid):
    r = mutated("restrict anonymous = 2", f"restrict anonymous = {value}")
    assert fid in ids(r)


def test_restrict_anonymous_unset():
    r = mutated("   restrict anonymous = 2\n", "")
    assert "restrict-anonymous-unset" in ids(r)


def test_invalid_users_no_root():
    r = mutated("invalid users = root", "invalid users = daemon")
    assert "invalid-users-no-root" in ids(r)


@pytest.mark.parametrize("key", ["username level", "password level"])
def test_credential_levels(key):
    r = mutated(f"{key} = 0", f"{key} = 2")
    assert f"{key.replace(' ', '-')}-set" in ids(r)


def test_ntlm_auth_yes():
    r = mutated("ntlm auth = ntlmv2-only", "ntlm auth = yes")
    assert "ntlm-auth-enabled" in ids(r)


def test_ntlm_auth_disabled_ok():
    r = mutated("ntlm auth = ntlmv2-only", "ntlm auth = disabled")
    assert not any(i.startswith("ntlm-auth") for i in ids(r))


def test_ntlm_auth_unset():
    r = mutated("   ntlm auth = ntlmv2-only\n", "")
    assert "ntlm-auth-unset" in ids(r)


def test_lanman_auth():
    r = mutated("lanman auth = no", "lanman auth = yes")
    assert "lanman-auth" in ids(r)


def test_raw_ntlmv2():
    r = mutated("raw ntlmv2 auth = no", "raw ntlmv2 auth = yes")
    assert "raw-ntlmv2-auth" in ids(r)


def test_client_plaintext_auth():
    r = mutated("client plaintext auth = no", "client plaintext auth = yes")
    assert "client-plaintext-auth" in ids(r)


def test_client_lanman_auth():
    r = mutated("client lanman auth = no", "client lanman auth = yes")
    assert "client-lanman-auth" in ids(r)


def test_client_ntlmv2_no():
    r = mutated("client ntlmv2 auth = yes", "client ntlmv2 auth = no")
    assert "client-ntlmv2-auth-no" in ids(r)


def test_spnego_disabled():
    r = mutated("client use spnego = yes", "client use spnego = no")
    assert "spnego-disabled" in ids(r)


def test_passdb_smbpasswd():
    r = mutated("passdb backend = tdbsam", "passdb backend = smbpasswd")
    assert "passdb-smbpasswd" in ids(r)


# --- signing / encryption -------------------------------------------------

def test_signing_disabled_critical():
    r = mutated("server signing = mandatory", "server signing = disabled")
    f = [x for x in r["findings"] if x["id"] == "server-signing-disabled"]
    assert f and f[0]["severity"] == "critical"


@pytest.mark.parametrize("value", ["auto", "default"])
def test_signing_not_mandatory(value):
    r = mutated("server signing = mandatory", f"server signing = {value}")
    assert "server-signing-not-mandatory" in ids(r)


def test_client_signing_disabled():
    r = mutated("client signing = mandatory", "client signing = disabled")
    assert "client-signing-disabled" in ids(r)


def test_smb_encrypt_off():
    r = mutated("smb encrypt = required", "smb encrypt = off", )
    assert "smb-encrypt-off" in ids(r)


def test_smb_encrypt_desired_low():
    text = GOOD.replace("smb encrypt = required", "smb encrypt = desired", 1)
    assert "smb-encrypt-desired" in ids(audit(text))


def test_smb_encrypt_unset():
    text = GOOD.replace("   smb encrypt = required\n", "", 1)
    assert "smb-encrypt-unset" in ids(audit(text))


def test_share_encrypt_off():
    text = GOOD.replace("[team]", "[team]\n   smb encrypt = off", 1)
    # last value wins within the section, so append after existing line
    text = GOOD.replace("   vfs objects = full_audit recycle",
                        "   smb encrypt = off\n"
                        "   vfs objects = full_audit recycle")
    assert "share-encrypt-off-team" in ids(audit(text))


# --- network / server -----------------------------------------------------

def test_interfaces_wildcard():
    r = mutated("interfaces = 127.0.0.1 192.168.1.10",
                "interfaces = 0.0.0.0")
    assert "interfaces-wildcard" in ids(r)


def test_bind_interfaces_only_no():
    r = mutated("bind interfaces only = yes", "bind interfaces only = no")
    assert "bind-interfaces-only-no" in ids(r)


def test_hosts_allow_all():
    r = mutated("hosts allow = 192.168.1.0/24 127.0.0.1",
                "hosts allow = ALL")
    assert "hosts-allow-all" in ids(r)


def test_hosts_allow_absent():
    r = mutated("   hosts allow = 192.168.1.0/24 127.0.0.1\n", "")
    assert "hosts-allow-absent" in ids(r)


def test_hosts_allow_synonym():
    r = mutated("hosts allow = 192.168.1.0/24 127.0.0.1",
                "allow hosts = 0.0.0.0/0")
    assert "hosts-allow-all" in ids(r)


def test_netbios_enabled():
    r = mutated("disable netbios = yes", "disable netbios = no")
    assert "netbios-enabled" in ids(r)


def test_smb_ports_139():
    r = mutated("smb ports = 445", "smb ports = 445 139")
    assert "netbios-enabled" in ids(r)


def test_wins_support():
    r = mutated("wins support = no", "wins support = yes")
    assert "wins-support" in ids(r)


def test_dns_proxy():
    r = mutated("dns proxy = no", "dns proxy = yes")
    assert "dns-proxy" in ids(r)


def test_wide_links_alone():
    r = mutated("wide links = no", "wide links = yes")
    assert "wide-links-yes" in ids(r)


def test_wide_links_unix_extensions_critical():
    text = GOOD.replace("wide links = no", "wide links = yes") \
               .replace("unix extensions = no", "unix extensions = yes")
    assert "wide-links-unix-extensions" in ids(audit(text))


def test_allow_insecure_wide_links():
    r = mutated("unix extensions = no",
                "unix extensions = no\n   allow insecure wide links = yes")
    assert "allow-insecure-wide-links" in ids(r)


def test_log_level_zero():
    r = mutated("log level = 1", "log level = 0")
    assert "log-level-low" in ids(r)


def test_log_level_high():
    r = mutated("log level = 1", "log level = 10")
    assert "log-level-high" in ids(r)


def test_deadtime_unset():
    r = mutated("deadtime = 15", "deadtime = 0")
    assert "deadtime-unset" in ids(r)


def test_load_printers():
    r = mutated("load printers = no", "load printers = yes")
    assert "load-printers" in ids(r)


def test_include_directive_info():
    r = mutated("workgroup = OFFICE",
                "workgroup = OFFICE\n   include = /etc/samba/extra.conf")
    assert "include-directive" in ids(r)


def test_script_hook_flagged():
    r = mutated("workgroup = OFFICE",
                "workgroup = OFFICE\n   add user script = /usr/sbin/adduser")
    assert "script-add-user-script" in ids(r)


def test_no_global_section():
    r = audit("[team]\n path = /srv/team\n valid users = @team\n")
    assert "no-global-section" in ids(r)


def test_no_shares_info():
    r = audit("[global]\n workgroup = X\n")
    assert "no-shares" in ids(r)


def test_parse_error_finding():
    r = audit("[global]\n workgroup = X\n bogus line\n")
    assert "parse-error" in ids(r)


# --- share checks ---------------------------------------------------------

def share_audit(extra, base_share="[data]\n   path = /srv/data\n"
                                   "   valid users = @team\n"
                                   "   read only = yes\n"
                                   "   browsable = no\n"):
    return audit(GOOD.split("[team]")[0] + base_share + extra)


def test_guest_ok_high():
    r = share_audit("   guest ok = yes\n")
    assert "guest-ok-data" in ids(r)


def test_public_synonym_guest():
    r = share_audit("   public = yes\n")
    assert "guest-ok-data" in ids(r)


def test_guest_writable_critical():
    r = share_audit("   guest ok = yes\n   writable = yes\n")
    f = [x for x in r["findings"] if x["id"] == "guest-writable-data"]
    assert f and f[0]["severity"] == "critical"


def test_guest_only():
    r = share_audit("   guest only = yes\n")
    assert "guest-only-data" in ids(r)


def test_writable_no_valid_users():
    r = audit(GOOD.split("[team]")[0] +
              "[data]\n path = /srv/data\n writable = yes\n"
              " vfs objects = full_audit\n max connections = 10\n")
    assert "writable-unrestricted-data" in ids(r)
    assert "share-no-valid-users-data" in ids(r)


def test_valid_users_everyone():
    r = share_audit("", "[data]\n path = /srv/data\n"
                        " valid users = everyone\n read only = yes\n")
    assert "valid-users-everyone-data" in ids(r)


def test_valid_users_root():
    r = share_audit("", "[data]\n path = /srv/data\n"
                        " valid users = root alice\n read only = yes\n")
    assert "valid-users-root-data" in ids(r)


def test_admin_users():
    r = share_audit("   admin users = alice\n")
    assert "admin-users-data" in ids(r)


def test_admin_users_root_critical():
    r = share_audit("   admin users = root\n")
    f = [x for x in r["findings"] if x["id"] == "admin-users-data"]
    assert f and f[0]["severity"] == "critical"


def test_force_user_root():
    r = share_audit("   force user = root\n")
    assert "force-user-root-data" in ids(r)


def test_force_group_root():
    r = share_audit("   force group = root\n")
    assert "force-group-privileged-data" in ids(r)


@pytest.mark.parametrize("mask", ["0777", "0666", "0776", "777"])
def test_create_mask_world_writable(mask):
    r = share_audit(f"   create mask = {mask}\n")
    assert "create-mask-world-writable-data" in ids(r)


def test_directory_mask_world_writable():
    r = share_audit("   directory mask = 0777\n")
    assert "directory-mask-world-writable-data" in ids(r)


def test_create_mask_world_read_medium():
    r = share_audit("   create mask = 0644\n")
    assert "create-mask-world-access-data" in ids(r)


def test_force_create_mode_world_writable():
    r = share_audit("   force create mode = 0666\n")
    assert "force-create-mode-world-writable-data" in ids(r)


def test_good_masks_ok():
    r = share_audit("   create mask = 0660\n   directory mask = 0770\n")
    assert not any("mask" in i for i in ids(r))


@pytest.mark.parametrize("path", ["/", "/etc", "/root", "/home"])
def test_sensitive_paths(path):
    r = share_audit("", f"[data]\n path = {path}\n valid users = @team\n"
                        " read only = yes\n")
    assert "sensitive-path-data" in ids(r)


def test_writable_web_root():
    r = share_audit("   writable = yes\n",
                    "[data]\n path = /var/www/html\n valid users = @team\n"
                    " vfs objects = full_audit\n max connections = 5\n")
    assert "web-root-writable-data" in ids(r)


def test_share_no_path():
    r = share_audit("", "[data]\n valid users = @team\n read only = yes\n")
    assert "share-no-path-data" in ids(r)


def test_browsable_share_low():
    r = share_audit("   browsable = yes\n")
    assert "browsable-data" in ids(r)


def test_homes_browsable():
    r = audit(GOOD.split("[team]")[0] +
              "[homes]\n browsable = yes\n writable = yes\n"
              " valid users = %S\n")
    assert "homes-browsable" in ids(r)


def test_homes_valid_users_not_percent_s():
    r = audit(GOOD.split("[team]")[0] +
              "[homes]\n browsable = no\n valid users = @team\n")
    assert "homes-valid-users" in ids(r)


def test_homes_no_valid_users():
    r = audit(GOOD.split("[team]")[0] + "[homes]\n browsable = no\n")
    assert "homes-no-valid-users" in ids(r)


def test_printers_share():
    r = audit(GOOD.split("[team]")[0] +
              "[printers]\n path = /var/spool/samba\n read only = yes\n")
    assert "printer-share-printers" in ids(r)


def test_print_dollar_writable_critical():
    r = audit(GOOD.split("[team]")[0] +
              "[print$]\n path = /var/lib/samba/printers\n"
              " writable = yes\n")
    assert "print-dollar-writable" in ids(r)


def test_write_list_everyone():
    r = share_audit("   write list = everyone\n")
    assert "write-list-everyone-data" in ids(r)


def test_nt_acl_support_no():
    r = share_audit("   nt acl support = no\n")
    assert "nt-acl-support-no-data" in ids(r)


def test_dos_filemode():
    r = share_audit("   dos filemode = yes\n")
    assert "dos-filemode-data" in ids(r)


def test_hide_dot_files_no():
    r = share_audit("   hide dot files = no\n")
    assert "hide-dot-files-no-data" in ids(r)


def test_no_audit_vfs_on_writable():
    r = share_audit("   writable = yes\n   max connections = 10\n")
    assert "no-audit-vfs-data" in ids(r)


def test_audit_vfs_present_ok():
    r = share_audit("   writable = yes\n   max connections = 10\n"
                    "   vfs objects = full_audit\n")
    assert "no-audit-vfs-data" not in ids(r)


def test_max_connections_info():
    r = share_audit("   writable = yes\n   vfs objects = full_audit\n")
    assert "max-connections-unset-data" in ids(r)


def test_share_wide_links():
    r = share_audit("   wide links = yes\n")
    assert "share-wide-links-data" in ids(r)


def test_share_root_preexec():
    r = share_audit("   root preexec = /usr/local/bin/hook.sh\n")
    assert "share-script-root-preexec-data" in ids(r)


def test_share_hosts_allow_all():
    r = share_audit("   hosts allow = ALL\n")
    assert "share-hosts-allow-all-data" in ids(r)


def test_unavailable_share_info_only():
    r = share_audit("   available = no\n   guest ok = yes\n")
    assert "share-unavailable-data" in ids(r)
    assert "guest-ok-data" not in ids(r)


# --- scoring / result shape ----------------------------------------------

def test_empty_input_raises():
    with pytest.raises(ValueError):
        audit_text("   \n  ")


def test_no_sections_raises():
    with pytest.raises(ValueError):
        audit_text("workgroup = X\n")


def test_score_never_negative():
    assert run_demo("bad")["score"] >= 0


def test_findings_sorted_by_severity():
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    r = run_demo("bad")
    sev = [order[f["severity"]] for f in r["findings"]]
    assert sev == sorted(sev)


def test_finding_shape():
    for f in run_demo("bad")["findings"]:
        assert set(f) == {"id", "severity", "title", "why", "evidence",
                          "fix"}
        assert f["fix"] and f["why"]


def test_config_summary():
    r = run_demo("good")
    assert r["config"]["share count"] == 2
    assert r["config"]["guest shares"] == "(none)"
    assert "team" in r["config"]["writable shares"]
    assert r["config"]["server min protocol"] == "SMB2_10"


def test_raw_config_not_in_result():
    r = audit(GOOD + "\n# secretmarker123\n")
    assert "secretmarker123" not in str(r)


# --- db / report ----------------------------------------------------------

def test_db_roundtrip(tmp_path):
    conn = dbmod.init_db(str(tmp_path / "t.db"))
    aid = dbmod.save_audit(conn, run_demo("mixed"))
    got = dbmod.get_audit(conn, aid)
    assert got["score"] == run_demo("mixed")["score"]
    assert got["findings"]
    assert dbmod.list_audits(conn)[0]["id"] == aid
    assert dbmod.get_audit(conn, 9999) is None


def test_markdown_report():
    md = to_markdown(run_demo("bad"))
    assert "Samba Config Security Audit" in md
    assert "Score:" in md and "BY: KADIM Mohamed" in md
    assert "smb1-server-enabled" in md


def test_markdown_clean():
    md = to_markdown(run_demo("good"))
    assert "No findings" in md


# --- CLI ------------------------------------------------------------------

def test_cli_list_demos(capsys):
    assert cli.main(["--list-demos"]) == 0
    out = capsys.readouterr().out
    assert "good" in out and "bad" in out


def test_cli_demo_no_save(capsys):
    assert cli.main(["--demo", "good", "--no-save"]) == 0
    assert "100/100" in capsys.readouterr().out


def test_cli_file(tmp_path, capsys):
    p = tmp_path / "smb.conf"
    p.write_text(GOOD)
    out = tmp_path / "report.md"
    assert cli.main(["--file", str(p), "--out", str(out),
                     "--no-save"]) == 0
    assert "Samba Config Security Audit" in out.read_text()


def test_cli_no_args(capsys):
    assert cli.main([]) == 2


# --- Flask UI -------------------------------------------------------------

@pytest.fixture()
def client(tmp_path):
    app = create_app(str(tmp_path / "web.db"))
    app.config["TESTING"] = True
    return app.test_client()


def test_web_index(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"Samba Config Security Auditor" in r.data
    assert b"signature.svg" in r.data


def test_web_demo_flow(client):
    r = client.post("/audit", data={"demo": "bad"})
    assert r.status_code == 302
    page = client.get(r.headers["Location"])
    assert page.status_code == 200
    assert b"Grade F" in page.data


def test_web_paste_flow(client):
    r = client.post("/audit", data={"name": "mine", "input": GOOD})
    assert r.status_code == 302
    page = client.get(r.headers["Location"])
    assert b"100/100" in page.data


def test_web_upload_flow(client):
    data = {"name": "up",
            "file": (io.BytesIO(GOOD.encode()), "smb.conf")}
    r = client.post("/audit", data=data,
                    content_type="multipart/form-data")
    assert r.status_code == 302


def test_web_bad_input_400(client):
    r = client.post("/audit", data={"input": "not a config"})
    assert r.status_code == 400


def test_web_unknown_demo_404(client):
    assert client.post("/audit", data={"demo": "nope"}).status_code == 404


def test_web_markdown_download(client):
    r = client.post("/audit", data={"demo": "mixed"})
    md = client.get(r.headers["Location"] + ".md")
    assert md.status_code == 200
    assert b"# Samba Config Security Audit" in md.data


def test_web_missing_audit_404(client):
    assert client.get("/audit/9999").status_code == 404
    assert client.get("/audit/9999.md").status_code == 404
