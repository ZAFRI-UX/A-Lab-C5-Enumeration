# IKB21403 — Vulnerability Analysis
## Chapter 5 — Enumeration Lab

**Name:** _(MUHAMMAD IMRAN ZAFRI BIN MOHD SUHAINI)_
**Class:** _(L01-B03)_

**Submission date:** 18/12/2026
**Minimum challenges required:** 10
**Challenges completed:** 10 (Section A — Basic Enumeration, Challenges 1–10)

---

## Lab Environment

| Role | Machine | OS | IP Address |
|---|---|---|---|
| Attacker | Kali Linux | Kali Rolling | Host-only: `192.168.56.x` + NAT (internet access) |
| Victim | Metasploitable 2 | Ubuntu 8.04 (Linux 2.6.24) | `192.168.56.106` |

Both VMs were set to **Host-only Adapter** (same virtual network) so the attacker machine could reach the victim directly. The Kali VM was additionally given a second adapter on **NAT** so it still had internet access for installing tools and running Challenge 3 (which queries a public domain rather than the victim).

Network connectivity was confirmed before starting:

![Ping connectivity test](evidence/00-network-connectivity-ping.png)

*Figure 0. `ping -c 4 192.168.56.106` from Kali — 4/4 packets received, confirming the attacker can reach the victim.*

**Note on tooling:** the brief's Challenge 1 command (`nbtstat`) is a native Windows command. Since this lab was carried out entirely from a Kali Linux attacker machine, the Linux equivalent `nmblookup` (from the Samba suite) was used instead — it queries the same NetBIOS name table information over the same protocol (UDP/137).

---

## Challenge 1 — NetBIOS Enumeration

**Command used:**
```
nmblookup -A 192.168.56.106
```
*(Linux equivalent of `nbtstat -a <target_IP>`, since no Windows attacker VM was used.)*

**Findings:**
- Hostname: `METASPLOITABLE` (`<00>` UNIQUE)
- Messenger service registered (`<03>`)
- File server / SMB service active (`<20>`) — confirms SMB sharing is running on this host
- Belongs to workgroup `WORKGROUP`, not a domain (`<00>` GROUP)
- Participates in browser elections (`<1e>` GROUP)

**Evidence:**

![NetBIOS enumeration](evidence/01-netbios-nmblookup.png)

**Limitations:** The reported MAC address (`00-00-00-00-00-00`) is a known artifact of querying NetBIOS over a routed/virtual network link and does not reflect the real NIC address — this is a tool/protocol quirk, not a misconfiguration on the target.

---

## Challenge 2 — Fast Nmap Scan

**Command used:**
```
nmap -F -n 192.168.56.106
```
The `-n` flag was added to skip DNS resolution, after the default command crashed on this Nmap build due to an internal DNS-resolver bug (`massdns` assertion failure) — a known issue in some Nmap 7.9x builds, unrelated to the target.

**Findings:** 18 open ports out of the 100 most common ports scanned, including:

| Port | Service |
|---|---|
| 21/tcp | ftp |
| 22/tcp | ssh |
| 23/tcp | telnet |
| 25/tcp | smtp |
| 53/tcp | domain (DNS) |
| 80/tcp | http |
| 111/tcp | rpcbind |
| 139/tcp | netbios-ssn |
| 445/tcp | microsoft-ds (SMB) |
| 513/tcp | login |
| 514/tcp | shell |
| 2049/tcp | nfs |
| 2121/tcp | ccproxy-ftp |
| 3306/tcp | mysql |
| 5432/tcp | postgresql |
| 5900/tcp | vnc |
| 6000/tcp | X11 |
| 8009/tcp | ajp13 |

This is a very wide attack surface, consistent with Metasploitable2 being deliberately misconfigured for training purposes — several of these (Telnet, old FTP, unauthenticated VNC/X11) are classic high-risk exposures.

**Evidence:**

![Nmap fast scan results](evidence/02-nmap-fast-scan.png)

**Limitations:** `-F` only checks the 100 most common ports, not all 65535 — a full scan (`-p-`) could reveal additional services outside this range.

---

## Challenge 3 — DNS Records

The brief asks to "find any public DNS," so a real-world domain (`google.com`) was queried directly, rather than the victim machine, to demonstrate the DNS record-enumeration technique.

**Commands used:**
```
nslookup google.com
dig ANY google.com
dig MX google.com
```

**Findings:**
- **A record:** `142.250.193.238` (IPv4)
- **AAAA record:** `2404:6800:4001:804::200e` (IPv6)
- **NS records:** `ns1.google.com` – `ns4.google.com`
- **SOA record:** `ns1.google.com`, admin contact `dns-admin.google.com`
- **MX record:** `smtp.google.com`, priority 10

**Evidence:**

![nslookup google.com](evidence/03-nslookup-google.png)
![dig ANY google.com](evidence/03-dig-any-google.png)
![dig MX google.com](evidence/03-dig-mx-google.png)

**Limitations:** The first attempt at this challenge failed with "network unreachable," because the Kali VM's only network adapter at that point was Host-only (needed to reach the victim), which has no route to the internet. This was resolved by adding a second NAT adapter to Kali, giving it both internal lab connectivity and internet access simultaneously.

---

## Challenge 4 — SNMPwalk

**Command used:**
```
snmpwalk -v1 -c public 192.168.56.106
```

**Findings:** The command timed out with no response. This was verified properly with a UDP port scan:
```
sudo nmap -sU -p161 192.168.56.106
```
which reported `161/udp filtered` — SNMP is **not exposed** on this target. Standard Metasploitable2 images do not ship with `snmpd` installed by default, so this negative result is expected and correctly confirmed rather than being a failed command.

**Evidence:**

![snmpwalk timeout](evidence/04-snmpwalk-timeout.png)
![UDP scan confirming SNMP filtered](evidence/04-nmap-udp-snmp-filtered.png)

**Limitations:** A "filtered" state means no response was received; it cannot fully distinguish between "service not installed" and "service installed but firewalled." Either way, it is not reachable/exploitable from the attacker's position.

---

## Challenge 5 — TTL OS Fingerprinting

**Command used:**
```
ping -c 4 192.168.56.106
```

**Findings:** All four replies returned `ttl=64`. Per the standard TTL reference table (64 = Linux/Unix, 128 = Windows, 255 = Cisco/BSD), this correctly fingerprints the target as a **Linux/Unix-based system**, consistent with Metasploitable2 being built on Ubuntu.

**Evidence:**

![TTL ping](evidence/05-ttl-ping.png)

**Limitations:** TTL-based OS fingerprinting is a coarse heuristic — it can be altered by the number of network hops (each router decrements TTL by 1) or deliberately spoofed, so it should be treated as corroborating evidence rather than definitive proof on its own.

---

## Challenge 6 — Anonymous LDAP Query

**Command used:**
```
ldapsearch -x -H ldap://192.168.56.106 -b "dc=example,dc=com"
```

**Findings:** The command returned `Can't contact LDAP server`, confirming port 389 is not open/listening — **LDAP is not exposed** on this target. This is consistent with it being absent from the Challenge 2 port list.

**Evidence:**

![ldapsearch failure](evidence/06-ldapsearch-fail.png)

**Limitations:** Same caveat as Challenge 4 — a connection failure confirms the service isn't reachable, but can't distinguish "not installed" from "blocked."

---

## Challenge 7 — SMTP VRFY / EXPN

**Commands used:**
```
nc 192.168.56.106 25
VRFY root
EXPN root
```

**Findings:**
- Banner: `220 metasploitable.localdomain ESMTP Postfix (Ubuntu)` — identifies the mail server software and OS
- `VRFY root` → `252 2.0.0 root` — **confirms `root` is a valid local account**, a real username-enumeration weakness
- `EXPN root` → `502 5.5.2 Error: command not recognized` — EXPN itself is disabled

**Evidence:**

![SMTP banner](evidence/07-smtp-banner.png)
![VRFY/EXPN exchange](evidence/07-smtp-vrfy-expn.png)

**Limitations:** Only `root` was tested; a fuller assessment would try a list of common usernames (`admin`, `msfadmin`, `www-data`, etc.) to map out which accounts exist.

---

## Challenge 8 — NTP Enumeration

**Command used:**
```
ntpq -p 192.168.56.106
```
(The `ntp` package has been superseded by `ntpsec` in current Kali repositories, which provides the same `ntpq` utility and was installed instead.)

**Findings:** The command returned `Socket error; probably ntpd is not running` — **NTP is not exposed** on this target, consistent with the earlier negative results for SNMP and LDAP.

**Evidence:**

![NTP service not running](evidence/08-ntp-no-service.png)

**Limitations:** As with Challenges 4 and 6, this confirms non-reachability rather than definitively proving the service is uninstalled versus firewalled.

---

## Challenge 9 — FTP Banner

**Command used:**
```
nc 192.168.56.106 21
```

**Findings:** Banner returned immediately: `220 (vsFTPd 2.3.4)`.

This is a significant finding: **vsFTPd 2.3.4 is a known backdoored version** (a compromised build was briefly distributed in 2011, tracked as CVE-2011-2523) that opens a root shell on port 6200 to anyone who connects after a specific trigger string in the username. This was identified purely through banner grabbing — exactly how a real attacker would first spot it — though actually exploiting it was out of scope for this enumeration-only lab.

**Evidence:**

![FTP banner](evidence/09-ftp-banner.png)

**Limitations:** Banner text can in principle be altered/faked by a hardened server to hide its real version; here it was taken at face value since this is a known training image with intentionally accurate (unmodified) banners.

---

## Challenge 10 — Anonymous FTP Login

**Commands used:**
```
ftp 192.168.56.106
Name: anonymous
Password: (blank)
ls
```

**Findings:** Login succeeded (`230 Login successful`) with no real credentials required — **anonymous FTP access is enabled**, a weak-configuration finding on its own, independent of the backdoor identified in Challenge 9.

**Evidence:**

![Anonymous FTP login](evidence/10-anonymous-ftp-login.png)

**Limitations:** The directory listing returned was empty/minimal in this session; a deeper assessment would also attempt to upload a test file to check for write access, not just read access.

---

## Summary of Key Findings

| # | Challenge | Result | Risk Note |
|---|---|---|---|
| 1 | NetBIOS Enumeration | Hostname, workgroup, SMB service disclosed | Low — info disclosure |
| 2 | Fast Nmap Scan | 18 open ports, very wide attack surface | High — many legacy/unauthenticated services |
| 3 | DNS Records | Full record set retrieved from a public domain | N/A — technique demo |
| 4 | SNMPwalk | Not exposed (confirmed via UDP scan) | None |
| 5 | TTL OS Fingerprinting | Correctly identified as Linux | Low — info disclosure |
| 6 | Anonymous LDAP | Not exposed | None |
| 7 | SMTP VRFY/EXPN | `root` account confirmed via VRFY | Medium — username enumeration |
| 8 | NTP Enumeration | Not exposed | None |
| 9 | FTP Banner | vsFTPd 2.3.4 identified (known backdoor version) | **Critical** |
| 10 | Anonymous FTP Login | Anonymous login allowed | High — unauthenticated access |

**Overall conclusion:** Enumeration alone, without any exploitation, was sufficient to identify one critical-severity finding (the backdoored FTP version) and several medium/high-severity misconfigurations (anonymous FTP, SMTP username enumeration, broad open port surface). This demonstrates why enumeration is treated as the foundation for building an attack path, per the lab's learning outcomes.
