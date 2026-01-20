# CIS Audit Report

**Score**: 9/9

| Check | Status | Fix |
|---|---|---|
| Disable cramfs | ✅ | `echo 'install cramfs /bin/true' > /etc/modprobe.d/cramfs.conf` |
| Permissions: /etc/passwd | ✅ | `chown root:root /etc/passwd && chmod 644 /etc/passwd` |
| Permissions: /etc/shadow | ✅ | `chown root:root /etc/shadow && chmod 644 /etc/shadow` |
| Permissions: /etc/group | ✅ | `chown root:root /etc/group && chmod 644 /etc/group` |
| Disable IP Forwarding | ✅ | `Set 'net.ipv4.ip_forward = 0' in /etc/sysctl.conf` |
| Disable Packet Redirects | ✅ | `Set net.ipv4.conf.all.send_redirects = 0` |
| SSH Protocol 2 | ✅ | `Add 'Protocol 2' to sshd_config` |
| SSH LogLevel INFO | ✅ | `Set 'LogLevel INFO'` |
| No Root Login | ✅ | `Set 'PermitRootLogin no'` |
