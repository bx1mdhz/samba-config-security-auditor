"""Demo smb.conf configs: good / mixed / bad. Fictional only."""
from checker import audit_text

GOOD = """
[global]
   workgroup = OFFICE
   server string = File server
   security = user
   map to guest = Never
   guest account = nobody
   restrict anonymous = 2
   invalid users = root
   null passwords = no
   encrypt passwords = yes
   passdb backend = tdbsam
   server min protocol = SMB2_10
   client min protocol = SMB2_10
   server max protocol = SMB3_11
   server signing = mandatory
   client signing = mandatory
   smb encrypt = required
   ntlm auth = ntlmv2-only
   lanman auth = no
   raw ntlmv2 auth = no
   client plaintext auth = no
   client lanman auth = no
   client ntlmv2 auth = yes
   client use spnego = yes
   interfaces = 127.0.0.1 192.168.1.10
   bind interfaces only = yes
   hosts allow = 192.168.1.0/24 127.0.0.1
   hosts deny = 0.0.0.0/0
   disable netbios = yes
   smb ports = 445
   wins support = no
   dns proxy = no
   wide links = no
   follow symlinks = no
   unix extensions = no
   log level = 1
   logging = file
   log file = /var/log/samba/log.%m
   max log size = 1000
   deadtime = 15
   max smbd processes = 100
   load printers = no
   username level = 0
   password level = 0

[team]
   comment = Team files
   path = /srv/samba/team
   valid users = @team
   guest ok = no
   writable = yes
   browsable = no
   create mask = 0660
   directory mask = 0770
   force create mode = 0660
   force directory mode = 0770
   force group = team
   hide dot files = yes
   nt acl support = yes
   dos filemode = no
   smb encrypt = required
   vfs objects = full_audit recycle
   full_audit:success = openat unlinkat renameat
   full_audit:failure = connect
   max connections = 50

[archive]
   comment = Read-only archive
   path = /srv/samba/archive
   valid users = @team
   guest ok = no
   read only = yes
   browsable = no
   create mask = 0640
   directory mask = 0750
   hide dot files = yes
   smb encrypt = required
   max connections = 50
"""

MIXED = """
[global]
   workgroup = WORKGROUP
   security = user
   map to guest = Bad User
   restrict anonymous = 1
   server min protocol = SMB2_02
   server signing = auto
   smb encrypt = desired
   ntlm auth = ntlmv2-only
   invalid users = root
   interfaces = 127.0.0.1 192.168.1.10
   bind interfaces only = yes
   hosts allow = 192.168.1.0/24
   disable netbios = yes
   smb ports = 445
   deadtime = 15
   max smbd processes = 100
   log level = 0
   load printers = yes

[homes]
   comment = Home Directories
   browsable = no
   writable = yes
   valid users = %S
   create mask = 0700
   directory mask = 0700

[shared]
   path = /srv/shared
   writable = yes
   guest ok = no
   create mask = 0770
   directory mask = 0770

[printers]
   path = /var/spool/samba
   printable = yes
   guest ok = no
   read only = yes
"""

BAD = """
[global]
   workgroup = WORKGROUP
   security = share
   map to guest = Bad Password
   guest account = root
   restrict anonymous = 0
   null passwords = yes
   encrypt passwords = no
   passdb backend = smbpasswd
   server min protocol = NT1
   client min protocol = NT1
   server max protocol = NT1
   server signing = disabled
   client signing = disabled
   smb encrypt = off
   ntlm auth = yes
   lanman auth = yes
   raw ntlmv2 auth = yes
   client plaintext auth = yes
   client lanman auth = yes
   client ntlmv2 auth = no
   hosts allow = ALL
   wide links = yes
   unix extensions = yes
   allow insecure wide links = yes
   follow symlinks = yes
   log level = 0
   load printers = yes
   wins support = yes
   dns proxy = yes
   username level = 2

[public]
   path = /
   public = yes
   writable = yes
   browseable = yes
   create mask = 0777
   directory mask = 0777
   force user = root
   admin users = root
   hide dot files = no
   nt acl support = no
   dos filemode = yes

[homes]
   browsable = yes
   writable = yes
   guest ok = yes

[print$]
   path = /var/lib/samba/printers
   writable = yes
   guest ok = yes
"""

DEMO_CONFIGS = {
    "good": ("Demo: hardened smb.conf", GOOD),
    "mixed": ("Demo: typical mixed smb.conf", MIXED),
    "bad": ("Demo: dangerous smb.conf", BAD),
}


def run_demo(key):
    entry = DEMO_CONFIGS.get(key)
    if entry is None:
        return None
    name, text = entry
    result = audit_text(text, name)
    result["demo_key"] = key
    return result
