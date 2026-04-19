# Hardner Security Audit Report

**Host:** web-edge-01  
**Target:** `ssh://ops@web-edge-01.example.com:22`  
**OS:** Ubuntu 22.04.4 LTS  
**Kernel:** 5.15.0-105-generic  
**Tool:** hardner v0.1.0  
**Started:** 2026-04-19T10:14:03Z  
**Finished:** 2026-04-19T10:14:38Z (duration 35012 ms)

---

## Executive Summary

A total of **7** findings were produced across 6 checks.

| Severity | Count |
|---|---|
| Critical | 1 |
| High     | 2 |
| Medium   | 1 |
| Low      | 1 |
| Info     | 2 |

| Category | Count |
|---|---|
| correlation | 1 |
| network | 2 |
| system | 2 |
| users | 2 |

---

## Key Risks

The top issues, ranked by severity:

- **[CRITICAL]** `COR-001` — SSH allows root login AND is publicly exposed
- **[CRITICAL]** `SYS-004-PERMITROOTLOGIN` — PermitRootLogin is enabled
- **[HIGH]** `NET-001-PUBLIC` — 2 service(s) bound to public interfaces
- **[HIGH]** `USR-004-FAIL` — 73 failed authentication attempts observed
- **[MEDIUM]** `SYS-002-OFF` — Automatic security updates are not enabled
- **[LOW]** `NET-001-NSTD` — 1 listener(s) on non-standard ports

---

## Correlated Risks

### `COR-001` SSH allows root login AND is publicly exposed _[CRITICAL]_

PermitRootLogin=yes combined with a publicly bound SSH port creates an internet-reachable single-credential path to full system compromise.

**Risk:** An attacker only needs the root password (or a single key compromise) to take over the host. Brute force tools target this configuration first.

**Linked findings:** SYS-004-PERMITROOTLOGIN, NET-001-PUBLIC

**Remediation:** Disable root login over SSH AND restrict the SSH port to trusted networks.

- Set `PermitRootLogin no` in /etc/ssh/sshd_config and reload sshd
- Restrict SSH at the firewall: `ufw allow from <admin-cidr> to any port 22`

---

## Detailed Findings

### Network

#### `NET-001-PUBLIC` 2 service(s) bound to public interfaces _[HIGH]_

Each listed service is reachable from any interface (0.0.0.0 / ::).

**Risk:** Publicly bound services maximise attack surface; one unauthenticated bug becomes internet-exploitable.

**Standards:** CIS 3.5 — Firewall Configuration; NIST 800-53 SC-7 — Boundary Protection

<details><summary>Evidence</summary>

```
tcp 0.0.0.0:22 -> "sshd",pid=812,fd=3
tcp 0.0.0.0:5432 -> "postgres",pid=1109,fd=7
```

</details>

**Remediation:** Either reconfigure the service to bind to 127.0.0.1, or restrict access at the firewall layer.

- Edit the service config to bind on 127.0.0.1.
- Or add a firewall rule: `ufw deny <port>/tcp`.

---

#### `NET-001-NSTD` 1 listener(s) on non-standard ports _[LOW]_

Non-standard ports are not inherently bad, but unexpected ones can indicate dev tools left running.

<details><summary>Evidence</summary>

```
tcp 127.0.0.1:9001 -> "node",pid=2201,fd=12
```

</details>

---

### System

#### `SYS-004-PERMITROOTLOGIN` PermitRootLogin is enabled _[CRITICAL]_

sshd reports permitrootlogin = yes

**Risk:** Direct root login over SSH means a single credential compromise yields full system control with no audit trail of which operator acted.

**Standards:** CIS 5.3 — Configure SSH Server; NIST 800-53 AC-17 — Remote Access

<details><summary>Evidence</summary>

```
permitrootlogin yes
```

</details>

**Remediation:** Set the recommended value in /etc/ssh/sshd_config and reload sshd.

- Edit /etc/ssh/sshd_config: `PermitRootLogin no`
- Validate: `sshd -t`
- Reload: `systemctl reload sshd`

<details><summary>Bash automation</summary>

```bash
sed -i '/^PermitRootLogin/d' /etc/ssh/sshd_config && echo 'PermitRootLogin no' >> /etc/ssh/sshd_config && sshd -t && systemctl reload sshd
```

</details>

<details><summary>Ansible automation</summary>

```yaml
- name: Harden sshd
  ansible.builtin.lineinfile:
    path: /etc/ssh/sshd_config
    regexp: '^PermitRootLogin'
    line: 'PermitRootLogin no'
  notify: reload sshd
```

</details>

---

#### `SYS-002-OFF` Automatic security updates are not enabled _[MEDIUM]_

Neither unattended-upgrades nor dnf-automatic appears to be enabled.

**Risk:** Unpatched systems are the most common entry point for opportunistic attackers. Public-facing services should be patched within 14-30 days of CVE disclosure.

**Remediation:** Enable an automatic security update mechanism appropriate for the distribution.

- Debian/Ubuntu: `apt-get install -y unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades`

---

### Users

#### `USR-004-FAIL` 73 failed authentication attempts observed _[HIGH]_

Failed-login records were extracted from auth.log/secure and grouped by source IP.

**Risk:** Sustained failed logins from a single source indicate password spraying or brute-force attempts.

<details><summary>Evidence</summary>

```
Top sources by failed-login count (recent log window):
     45  203.0.113.42
     17  198.51.100.7
     11  192.0.2.50
```

</details>

**Remediation:** Throttle and alert on repeated failures; install fail2ban or sshguard.

- Install fail2ban: `apt-get install -y fail2ban`
- Enable & start: `systemctl enable --now fail2ban`

---

## Hardening Recommendations

The following actions, derived from the findings above, are listed in order of severity.

1. **SSH allows root login AND is publicly exposed** _[CRITICAL]_  
   Disable root login over SSH AND restrict the SSH port to trusted networks.
2. **PermitRootLogin is enabled** _[CRITICAL]_  
   Set the recommended value in /etc/ssh/sshd_config and reload sshd.
3. **2 service(s) bound to public interfaces** _[HIGH]_  
   Either reconfigure the service to bind to 127.0.0.1, or restrict access at the firewall layer.
4. **73 failed authentication attempts observed** _[HIGH]_  
   Throttle and alert on repeated failures; install fail2ban or sshguard.
5. **Automatic security updates are not enabled** _[MEDIUM]_  
   Enable an automatic security update mechanism appropriate for the distribution.

---

## Appendix A — Check Run Inventory

| Check ID | Title | Category | Findings | Duration (ms) | Error |
|---|---|---|---|---|---|
| `USR-001` | Multiple accounts with UID 0 | users | 1 | 12 |  |
| `USR-004` | Failed authentication attempts | users | 1 | 88 |  |
| `NET-001` | Open listening ports | network | 3 | 45 |  |
| `SYS-001` | OS release & kernel | system | 1 | 8 |  |
| `SYS-002` | Automatic security updates | system | 1 | 14 |  |
| `SYS-004` | OpenSSH server configuration | system | 2 | 31 |  |

## Appendix B — Audit Trail

Every command executed by this tool was recorded to:

```
hardner-audit.jsonl
```
