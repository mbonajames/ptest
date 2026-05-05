"""
Agentic Penetration Testing MCP Server
────────────────────────────────────────
Exposes penetration testing capabilities as MCP tools for Claude Code.
Covers: Network · Web App · Database · WiFi · Active Directory · Identity

Every offensive tool has a dry_run=True default — Claude must describe the
action and get user approval before executing (dry_run=False).

Run on Kali Linux:
  python server.py
"""

import session as sess
import report_generator as rg
from tools import network, webapp, database, wifi, activedirectory, identity
from tools.executor import get_impact, tool_available
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("Pentest Agent")


# ── Session Management ─────────────────────────────────────────────────────────

@mcp.tool()
def start_engagement(
    engagement_name: str,
    category: str,
    scope: str,
    description: str = "",
) -> str:
    """
    Start a new penetration testing engagement. Call this first.

    Args:
        engagement_name: Descriptive name, e.g. "Hope International Internal Network May 2026"
        category: network | webapp | database | wifi | activedirectory | identity
        scope: Comma-separated targets — IPs, CIDRs, domains, or URLs
        description: Optional rules of engagement / notes
    """
    valid = ["network", "webapp", "database", "wifi", "activedirectory", "identity"]
    if category not in valid:
        return f"Invalid category '{category}'. Choose from: {', '.join(valid)}"

    scope_list = [s.strip() for s in scope.split(",") if s.strip()]
    sess.start_new(engagement_name, category, scope_list)

    first_steps = {
        "network": (
            "1. passive_recon(domain) — OSINT, no target contact\n"
            "2. host_discovery(network_range) — find live hosts\n"
            "3. port_scan(target, scan_type='basic') — identify services\n"
            "4. smb_enumerate / run_nmap_script based on open ports"
        ),
        "webapp": (
            "1. passive_recon(domain) — OSINT\n"
            "2. web_fingerprint(url) — tech stack & WAF detection\n"
            "3. web_scan(url, scan_type='nikto') — vulnerability scan\n"
            "4. directory_brute(url) — discover hidden paths\n"
            "5. sql_injection_test(url) — if input forms found"
        ),
        "database": (
            "1. port_scan(target, ports='1433,1521,3306,5432,27017,6379') — find DB services\n"
            "2. database_probe(target) — detect DB type and version\n"
            "3. run_nmap_script for DB-specific NSE scripts\n"
            "4. database_brute for default/weak credentials"
        ),
        "wifi": (
            "1. enable_monitor_mode(interface) — prepare interface\n"
            "2. wifi_scan(interface) — discover networks\n"
            "3. wifi_capture_handshake(interface, bssid, channel) — passive capture\n"
            "4. wifi_crack(capture_file) — offline password recovery"
        ),
        "activedirectory": (
            "1. port_scan(dc_ip, ports='88,389,445,636,3268') — confirm DC\n"
            "2. ad_enumerate(dc_ip, domain) — users, groups, GPOs\n"
            "3. ad_user_enum(dc_ip, domain, userlist) — valid users via Kerberos\n"
            "4. ad_attack(kerberoast/asreproast/password_spray, ...)"
        ),
        "identity": (
            "1. Enumerate valid usernames first (ad_user_enum or passive recon)\n"
            "2. crackmapexec_smb for password policy (avoid lockouts)\n"
            "3. test_credential — validate known/default credentials\n"
            "4. brute_force with small targeted wordlists"
        ),
    }

    return (
        f"Engagement started.\n"
        f"  Name     : {engagement_name}\n"
        f"  Category : {category}\n"
        f"  Scope    : {', '.join(scope_list)}\n"
        f"  Phase    : reconnaissance\n\n"
        f"Recommended first steps:\n{first_steps.get(category, '')}"
    )


@mcp.tool()
def get_engagement_status() -> str:
    """
    Get current engagement state: scope, phase, discovered hosts,
    findings summary, and captured credentials.
    """
    return sess.summary()


@mcp.tool()
def set_phase(phase: str) -> str:
    """
    Move to a specific engagement phase.

    Phases: reconnaissance | scanning | enumeration | exploitation |
            post_exploitation | reporting
    """
    valid = ["reconnaissance", "scanning", "enumeration", "exploitation", "post_exploitation", "reporting"]
    if phase not in valid:
        return f"Invalid phase. Valid phases: {', '.join(valid)}"
    sess.set_phase(phase)
    return f"Phase set to: {phase}"


@mcp.tool()
def add_finding(
    severity: str,
    title: str,
    description: str,
    host: str = "",
    port: int = 0,
    tool: str = "manual",
    recommendation: str = "",
) -> str:
    """
    Add a finding to the engagement. Use this to record discoveries
    that are not auto-captured by tool wrappers.

    severity: critical | high | medium | low | info
    """
    valid_sev = ["critical", "high", "medium", "low", "info"]
    if severity.lower() not in valid_sev:
        return f"Invalid severity. Use: {', '.join(valid_sev)}"
    sess.add_finding(severity, title, description, host, port, tool, recommendation)
    return f"Finding added: [{severity.upper()}] {title}"


@mcp.tool()
def add_credential(
    host: str,
    service: str,
    username: str,
    password: str = "",
    hash_val: str = "",
    notes: str = "",
) -> str:
    """Record a captured credential or hash."""
    sess.add_credential(host, service, username, password, hash_val, notes)
    return f"Credential recorded: {username}@{host} ({service})"


# ── Advisory Tools ─────────────────────────────────────────────────────────────

@mcp.tool()
def describe_tool(tool_name: str) -> str:
    """
    Get the impact description and availability of a specific tool.
    Always call this before proposing a tool to the user.
    """
    impact = get_impact(tool_name)
    available = tool_available(tool_name)
    status = "✓ Installed" if available else "✗ Not found — install with: sudo apt install " + tool_name
    return f"Tool   : {tool_name}\nStatus : {status}\nImpact : {impact}"


@mcp.tool()
def list_tools_for_category(category: str) -> str:
    """
    List all pentesting tools available for a category and what they do.

    Categories: network | webapp | database | wifi | activedirectory | identity
    """
    catalog = {
        "network": [
            "nmap            — Port scan, service/OS detection, NSE scripts",
            "masscan         — Ultra-fast port scanner (very noisy)",
            "netdiscover     — ARP host discovery on LAN",
            "arp-scan        — ARP host discovery",
            "enum4linux-ng   — SMB/NetBIOS enumeration",
            "smbclient       — SMB share enumeration and access",
            "snmpwalk        — SNMP enumeration",
            "theHarvester    — OSINT: emails, subdomains, IPs from public sources",
            "amass           — DNS subdomain enumeration",
            "dig             — DNS record lookups",
            "whois           — Domain/IP registration info",
            "traceroute      — Network path tracing",
        ],
        "webapp": [
            "nikto           — Web server vulnerability scanner",
            "gobuster        — Directory and file brute force",
            "ffuf            — Fast web fuzzer",
            "nuclei          — Template-based vulnerability scanner",
            "wpscan          — WordPress vulnerability scanner",
            "sqlmap          — SQL injection detection and exploitation",
            "whatweb         — Web technology fingerprinting",
            "wafw00f         — WAF detection",
            "curl            — Manual HTTP request inspection",
        ],
        "database": [
            "sqlmap          — SQL injection (MySQL, MSSQL, PostgreSQL, Oracle)",
            "nmap db scripts — mysql-*, mssql-*, oracle-*, mongodb-*, redis-*",
            "hydra           — Database authentication brute force",
            "impacket-mssqlclient — MSSQL interactive client",
        ],
        "wifi": [
            "airmon-ng       — Enable/disable monitor mode",
            "airodump-ng     — WiFi network discovery and packet capture",
            "aireplay-ng     — Deauthentication and packet injection",
            "aircrack-ng     — WPA/WEP handshake cracking (CPU)",
            "hashcat         — GPU-accelerated password cracking",
            "wifite          — Automated WiFi attack framework",
            "hcxdumptool     — PMKID capture (clientless attack)",
        ],
        "activedirectory": [
            "bloodhound-python   — AD attack path data collection",
            "ldapdomaindump      — Full LDAP enumeration",
            "kerbrute            — User enumeration and password spray via Kerberos",
            "impacket-GetUserSPNs— Kerberoasting: TGS hashes for offline cracking",
            "impacket-GetNPUsers — AS-REP roasting: hashes for accounts without pre-auth",
            "impacket-secretsdump— DCSync: extract all domain hashes",
            "impacket-psexec     — Remote code execution via SMB",
            "evil-winrm          — WinRM interactive shell",
            "netexec/crackmapexec— SMB/LDAP/WinRM Swiss army knife",
            "responder           — LLMNR/NBT-NS/mDNS hash capture",
            "enum4linux-ng       — SMB/NetBIOS enumeration",
        ],
        "identity": [
            "hydra           — Multi-protocol brute force (SSH, FTP, SMB, RDP, HTTP...)",
            "medusa          — Parallel brute force",
            "hashcat         — Hash cracking: NTLM, NTLMv2, Kerberoast, bcrypt, WPA2",
            "john            — John the Ripper: versatile hash cracker",
            "netexec/cme     — Credential validation across AD environment",
            "searchsploit    — Local Exploit-DB search",
            "msfconsole      — Metasploit exploitation framework",
        ],
    }
    if category not in catalog:
        return f"Unknown category '{category}'. Valid: {', '.join(catalog.keys())}"
    lines = [f"Tools for {category.upper()} penetration testing:\n"]
    lines += [f"  • {t}" for t in catalog[category]]
    return "\n".join(lines)


# ── Reconnaissance ─────────────────────────────────────────────────────────────

@mcp.tool()
def passive_recon(domain: str) -> str:
    """
    Passive OSINT reconnaissance on a domain — no direct contact with target.
    Runs: WHOIS, DNS record enumeration, theHarvester (emails/subdomains from public sources).

    Args:
        domain: Target domain, e.g. example.com
    """
    results = []

    r = network.whois_lookup(domain)
    results.append(f"=== WHOIS ===\n{(r.get('stdout') or r.get('stderr', ''))[:2000]}")

    r = network.dns_enum(domain)
    results.append(f"\n=== DNS Records ===\n{r.get('stdout', '')[:2000]}")

    r = network.passive_recon(domain)
    results.append(f"\n=== theHarvester (OSINT) ===\n{(r.get('stdout') or r.get('stderr', ''))[:3000]}")

    return "\n".join(results)


@mcp.tool()
def host_discovery(
    network_range: str,
    method: str = "arp",
    dry_run: bool = True,
) -> str:
    """
    Discover live hosts on a network range.

    Args:
        network_range: CIDR or range, e.g. 192.168.1.0/24
        method: arp (LAN only, fast) | ping (ICMP sweep) | nmap (comprehensive)
        dry_run: True = describe action only; False = execute
    """
    impact_map = {
        "arp":  "Sends ARP broadcasts on local subnet — visible to all hosts and switches.",
        "ping": "ICMP echo sweep — low noise, visible on monitored networks.",
        "nmap": "nmap -sn sweep — moderate traffic, connects to common ports.",
    }
    impact = impact_map.get(method, "Unknown method.")

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Action  : Host discovery\n"
            f"  Target  : {network_range}\n"
            f"  Method  : {method}\n"
            f"  Impact  : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    if method == "arp":
        r = network.arp_scan("eth0", network_range)
    elif method == "ping":
        r = network.nmap_scan(network_range, extra_args="-sn")
    else:
        r = network.nmap_scan(network_range, extra_args="-sn -PS22,80,443,8080")

    return f"Host discovery ({method}) on {network_range}:\n\n{r.get('stdout') or r.get('stderr', 'No output')}"


@mcp.tool()
def port_scan(
    target: str,
    scan_type: str = "basic",
    ports: str = "",
    dry_run: bool = True,
) -> str:
    """
    Run an nmap port scan against a target.

    Args:
        target: IP, hostname, or CIDR range
        scan_type:
          basic   — Top 1000 TCP ports with service/version detection
          stealth — SYN scan (requires root, less logged by apps)
          full    — All 65535 TCP ports
          udp     — Top 200 UDP ports
          vuln    — Run vulnerability NSE scripts (NOISY — triggers IDS)
          os      — OS fingerprinting
        ports:  Override port range, e.g. "80,443,8080" or "1-1024"
        dry_run: True = describe only; False = execute
    """
    impact_map = {
        "basic":   "Connects to detected open ports — service banners logged by targets.",
        "stealth": "SYN scan — avoids full TCP connection, still visible to IDS/firewall.",
        "full":    "Scans all 65535 ports — slow, high traffic, very visible.",
        "udp":     "UDP scan — slow, may crash some UDP services.",
        "vuln":    "Sends exploit-like probes — WILL trigger IDS/IPS/EDR.",
        "os":      "OS fingerprinting probe packets.",
    }
    impact = impact_map.get(scan_type, "Network scan.")

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Action    : nmap port scan\n"
            f"  Target    : {target}\n"
            f"  Scan type : {scan_type}\n"
            f"  Ports     : {ports or 'default for scan type'}\n"
            f"  Impact    : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    r = network.nmap_scan(target, scan_type, ports)
    return f"Port scan ({scan_type}) on {target}:\n\n{r.get('stdout') or r.get('stderr', 'No output')}"


# ── Web Application ────────────────────────────────────────────────────────────

@mcp.tool()
def web_fingerprint(url: str) -> str:
    """
    Identify web technologies, CMS, server type, and WAF on a target URL.
    Low impact — passive analysis of HTTP response headers.
    """
    results = []
    r = webapp.whatweb(url)
    results.append(f"=== WhatWeb ===\n{r.get('stdout', '')[:2000]}")
    r = webapp.wafw00f(url)
    results.append(f"\n=== WAF Detection ===\n{r.get('stdout', '')[:1000]}")
    return "\n".join(results)


@mcp.tool()
def web_scan(
    url: str,
    scan_type: str = "nikto",
    dry_run: bool = True,
) -> str:
    """
    Scan a web application for vulnerabilities.

    Args:
        url: Target URL
        scan_type: nikto | nuclei | full (both)
        dry_run: True = describe only; False = execute
    """
    impact = "Sends multiple HTTP requests to target — highly visible in web server access logs."

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Action    : Web vulnerability scan ({scan_type})\n"
            f"  Target    : {url}\n"
            f"  Impact    : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    results = []
    if scan_type in ("nikto", "full"):
        r = webapp.nikto_scan(url)
        results.append(f"=== Nikto ===\n{(r.get('stdout') or r.get('stderr', ''))[:4000]}")
    if scan_type in ("nuclei", "full"):
        r = webapp.nuclei_scan(url)
        results.append(f"\n=== Nuclei ===\n{(r.get('stdout') or r.get('stderr', ''))[:4000]}")

    return "\n".join(results)


@mcp.tool()
def directory_brute(
    url: str,
    wordlist: str = "/usr/share/wordlists/dirb/common.txt",
    extensions: str = "php,html,txt,js,bak,config,xml",
    dry_run: bool = True,
) -> str:
    """
    Discover hidden directories and files with gobuster.

    Args:
        url: Base URL
        wordlist: Path to wordlist
        extensions: File extensions to test
        dry_run: True = describe only; False = execute
    """
    impact = "Sends thousands of HTTP requests — logged by web server, may trigger WAF rate limits."

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Action    : Directory brute force\n"
            f"  Target    : {url}\n"
            f"  Wordlist  : {wordlist}\n"
            f"  Extensions: {extensions}\n"
            f"  Impact    : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    r = webapp.gobuster_dir(url, wordlist, extensions)
    return f"Directory brute on {url}:\n\n{r.get('stdout') or r.get('stderr', 'No output')}"


@mcp.tool()
def sql_injection_test(
    url: str,
    post_data: str = "",
    level: int = 1,
    dry_run: bool = True,
) -> str:
    """
    Test for SQL injection vulnerabilities with sqlmap.

    Args:
        url: Target URL — include GET parameters: http://site.com/page?id=1
        post_data: POST body, e.g. "username=admin&password=test"
        level: Test thoroughness 1-5 (higher = more probes, noisier)
        dry_run: True = describe only; False = execute
    """
    impact = (
        f"sqlmap sends crafted SQL payloads — WILL appear in app and DB logs. "
        f"Level {level} — {'conservative' if level <= 2 else 'aggressive'} probing."
    )

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Action : SQL injection test\n"
            f"  Target : {url}\n"
            f"  Method : {'POST' if post_data else 'GET'}\n"
            f"  Level  : {level}\n"
            f"  Impact : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    r = webapp.sqlmap_scan(url, post_data, level)
    output = r.get("stdout") or r.get("stderr", "No output")

    if any(kw in output.lower() for kw in ["is vulnerable", "injectable", "injection point"]):
        sess.add_finding(
            "high", "SQL Injection Detected",
            f"SQLi confirmed at {url}",
            tool="sqlmap",
            recommendation="Use parameterized queries / prepared statements. Sanitize all inputs.",
        )

    return f"SQLMap on {url}:\n\n{output[:5000]}"


# ── Network Enumeration ────────────────────────────────────────────────────────

@mcp.tool()
def smb_enumerate(
    target: str,
    username: str = "",
    password: str = "",
    dry_run: bool = True,
) -> str:
    """
    Enumerate SMB: shares, users, groups, password policy on a Windows/Samba host.

    Args:
        target: IP or hostname
        username/password: Domain or local credentials (anonymous if blank)
        dry_run: True = describe only; False = execute
    """
    impact = "SMB queries — generates Windows Security Event Log entries (4625, 4624)."

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Action : SMB enumeration\n"
            f"  Target : {target}\n"
            f"  Auth   : {'as ' + username if username else 'anonymous'}\n"
            f"  Impact : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    results = []
    r = network.enum4linux(target)
    results.append(f"=== enum4linux-ng ===\n{(r.get('stdout') or r.get('stderr', ''))[:4000]}")
    r = network.smb_list_shares(target, username, password)
    results.append(f"\n=== SMB Shares ===\n{(r.get('stdout') or r.get('stderr', ''))[:2000]}")
    return "\n".join(results)


@mcp.tool()
def run_nmap_script(
    target: str,
    script: str,
    ports: str = "",
    dry_run: bool = True,
) -> str:
    """
    Run a specific nmap NSE script.

    Args:
        target: IP or hostname
        script: Script name(s), e.g. "smb-vuln-ms17-010" or "http-shellshock"
        ports: Optional port restriction, e.g. "445" or "80,443"
        dry_run: True = describe only; False = execute

    Common scripts:
      smb-vuln-ms17-010   EternalBlue check (MS17-010)
      ftp-anon            Anonymous FTP login check
      ssh-brute           SSH brute force
      ssl-heartbleed      Heartbleed check
      http-shellshock     Shellshock check
      ms-sql-info         MSSQL version info
    """
    impact = f"NSE script '{script}' — vulnerability scripts send exploit-like probes."

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Action : nmap --script={script}\n"
            f"  Target : {target}\n"
            f"  Ports  : {ports or 'auto'}\n"
            f"  Impact : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    r = network.nmap_scan(target, "basic", ports, extra_args=f"--script={script}")
    return f"nmap --script={script} on {target}:\n\n{r.get('stdout') or r.get('stderr', '')}"


# ── Database ───────────────────────────────────────────────────────────────────

@mcp.tool()
def database_probe(
    target: str,
    db_type: str = "all",
    dry_run: bool = True,
) -> str:
    """
    Probe database services — detect type, version, empty/default credentials.

    Args:
        target: IP or hostname
        db_type: all | mysql | mssql | postgresql | oracle | mongodb | redis
        dry_run: True = describe only; False = execute
    """
    impact = "Connects to database ports — logged in DB audit trails."

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Action  : Database probe\n"
            f"  Target  : {target}\n"
            f"  DB type : {db_type}\n"
            f"  Impact  : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    results = []
    if db_type in ("all", "mssql", "mysql", "postgresql", "oracle"):
        r = database.nmap_db_scripts(target)
        results.append(f"=== DB Detection (nmap) ===\n{r.get('stdout', '')[:3000]}")
    if db_type in ("all", "mongodb"):
        r = database.mongodb_probe(target)
        results.append(f"\n=== MongoDB ===\n{r.get('stdout', '')[:1000]}")
    if db_type in ("all", "redis"):
        r = database.redis_probe(target)
        results.append(f"\n=== Redis ===\n{r.get('stdout', '')[:1000]}")

    return "\n".join(results) or f"No output for {db_type} probe on {target}"


@mcp.tool()
def database_brute(
    target: str,
    db_type: str,
    userlist: str,
    passlist: str,
    dry_run: bool = True,
) -> str:
    """
    Brute force database authentication.

    Args:
        target: IP or hostname
        db_type: mysql | mssql | postgres | oracle
        userlist: Path to username list
        passlist: Path to password list
        dry_run: True = describe only; False = execute
    """
    impact = f"Authentication attempts against {db_type} — logged in DB audit log. May lock accounts."

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Action   : Database brute force\n"
            f"  Target   : {target}\n"
            f"  DB type  : {db_type}\n"
            f"  Impact   : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    r = database.brute_db(target, db_type, userlist, passlist)
    return f"DB brute ({db_type}) on {target}:\n\n{r.get('stdout') or r.get('stderr', 'No output')}"


# ── WiFi ───────────────────────────────────────────────────────────────────────

@mcp.tool()
def enable_monitor_mode(interface: str, dry_run: bool = True) -> str:
    """
    Enable monitor mode on a wireless interface (required before wifi_scan).

    Args:
        interface: Physical interface name, e.g. wlan0
        dry_run: True = describe only; False = execute
    """
    impact = "Disables normal WiFi on this interface — other apps using it will lose connectivity."

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Action    : Enable monitor mode on {interface}\n"
            f"  Impact    : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    r = wifi.enable_monitor_mode(interface)
    return f"Monitor mode:\n{r.get('stdout') or r.get('stderr', '')}"


@mcp.tool()
def wifi_scan(
    interface: str = "wlan0mon",
    duration: int = 30,
    dry_run: bool = True,
) -> str:
    """
    Passive WiFi network discovery with airodump-ng.
    Interface must already be in monitor mode.

    Args:
        interface: Monitor mode interface (typically wlan0mon)
        duration: Scan duration in seconds
        dry_run: True = describe only; False = execute
    """
    impact = "Passive capture only — no interaction with networks, no client disruption."

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Action    : WiFi scan ({duration}s)\n"
            f"  Interface : {interface}\n"
            f"  Impact    : {impact}\n\n"
            f"Note: Run enable_monitor_mode first if not already done.\n"
            f"Call again with dry_run=False to execute."
        )

    r = wifi.wifi_scan(interface, duration)
    return f"WiFi scan:\n\n{r.get('stdout') or r.get('stderr', 'No output')}"


@mcp.tool()
def wifi_capture_handshake(
    interface: str,
    bssid: str,
    channel: int,
    output_file: str = "/tmp/capture",
    duration: int = 60,
    send_deauth: bool = False,
    dry_run: bool = True,
) -> str:
    """
    Capture WPA/WPA2 handshake from a target AP.

    Args:
        interface: Monitor mode interface
        bssid: Target AP MAC address (from wifi_scan output)
        channel: AP operating channel (from wifi_scan output)
        output_file: Capture file prefix path
        duration: Capture duration in seconds
        send_deauth: Send deauth frames to force client reconnect (active — disconnects clients)
        dry_run: True = describe only; False = execute
    """
    if send_deauth:
        impact = "ACTIVE ATTACK: Deauth frames sent — all clients on this AP will briefly disconnect."
    else:
        impact = "Passive capture — waits for natural client authentication. No disruption."

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Action   : WPA handshake capture\n"
            f"  BSSID    : {bssid}\n"
            f"  Channel  : {channel}\n"
            f"  Duration : {duration}s\n"
            f"  Deauth   : {'YES — ACTIVE ATTACK' if send_deauth else 'No (passive)'}\n"
            f"  Impact   : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    r = wifi.capture_handshake(interface, bssid, channel, output_file, duration)
    results = [f"Capture: {r.get('stderr', '')[:500]}"]

    if send_deauth:
        dr = wifi.deauth_attack(interface, bssid)
        results.append(f"Deauth: {dr.get('stdout') or dr.get('stderr', '')}")

    return "\n".join(results) + f"\n\nCapture file: {output_file}-01.cap"


@mcp.tool()
def wifi_crack(
    capture_file: str,
    wordlist: str = "/usr/share/wordlists/rockyou.txt",
    use_hashcat: bool = True,
    dry_run: bool = True,
) -> str:
    """
    Crack a captured WPA/WPA2 handshake offline.

    Args:
        capture_file: Path to .cap file
        wordlist: Path to wordlist
        use_hashcat: True = hashcat (GPU, faster); False = aircrack-ng (CPU)
        dry_run: True = describe only; False = execute
    """
    impact = "Completely offline — no network interaction. CPU/GPU intensive."

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Action   : WPA crack\n"
            f"  File     : {capture_file}\n"
            f"  Wordlist : {wordlist}\n"
            f"  Engine   : {'hashcat (GPU)' if use_hashcat else 'aircrack-ng (CPU)'}\n"
            f"  Impact   : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    r = wifi.hashcat_wpa(capture_file, wordlist) if use_hashcat else wifi.crack_wpa(capture_file, wordlist)
    return f"WiFi crack result:\n\n{r.get('stdout') or r.get('stderr', 'No output')}"


# ── Active Directory ───────────────────────────────────────────────────────────

@mcp.tool()
def ad_enumerate(
    dc_ip: str,
    domain: str,
    username: str = "",
    password: str = "",
    dry_run: bool = True,
) -> str:
    """
    Enumerate Active Directory: users, groups, GPOs, shares, trusts.

    Args:
        dc_ip: Domain controller IP address
        domain: Domain name, e.g. corp.local
        username/password: Domain credentials (anonymous = limited results)
        dry_run: True = describe only; False = execute
    """
    impact = "LDAP queries logged on DC (Event ID 4662). Comprehensive collection triggers EDR."

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Action : AD enumeration\n"
            f"  DC IP  : {dc_ip}\n"
            f"  Domain : {domain}\n"
            f"  Auth   : {'as ' + username if username else 'unauthenticated (limited)'}\n"
            f"  Impact : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    results = []
    r = activedirectory.enum_domain(dc_ip, domain, username, password)
    results.append(f"=== Domain Enumeration ===\n{(r.get('stdout') or r.get('stderr', ''))[:4000]}")

    if username:
        r = activedirectory.ldap_dump(dc_ip, domain, username, password)
        results.append(f"\n=== LDAP Dump ===\n{(r.get('stdout') or r.get('stderr', ''))[:2000]}")

    return "\n".join(results)


@mcp.tool()
def ad_user_enum(
    dc_ip: str,
    domain: str,
    userlist: str,
    dry_run: bool = True,
) -> str:
    """
    Enumerate valid domain users via Kerberos pre-authentication (no credentials needed).

    Args:
        dc_ip: Domain controller IP
        domain: Domain name
        userlist: Path to username wordlist
        dry_run: True = describe only; False = execute
    """
    impact = "AS-REQ packets to Kerberos — logged on DC as Event ID 4768. Invalid users return error code."

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Action   : Kerberos user enumeration\n"
            f"  DC IP    : {dc_ip}\n"
            f"  Domain   : {domain}\n"
            f"  Userlist : {userlist}\n"
            f"  Impact   : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    r = activedirectory.kerbrute_userenum(dc_ip, domain, userlist)
    return f"Kerbrute user enum:\n\n{r.get('stdout') or r.get('stderr', '')}"


@mcp.tool()
def ad_attack(
    attack_type: str,
    dc_ip: str,
    domain: str,
    username: str = "",
    password: str = "",
    extra_param: str = "",
    dry_run: bool = True,
) -> str:
    """
    Execute an Active Directory attack technique.

    Args:
        attack_type:
          kerberoast      Request TGS for SPN accounts → crack offline for service account passwords
          asreproast      Get AS-REP hashes for pre-auth-disabled accounts → crack offline
          password_spray  Test 1 password against many users (extra_param = path to userlist)
          secretsdump     DCSync to extract all domain password hashes (requires DA)
          bloodhound      Collect full AD graph for BloodHound attack path analysis
          responder       Capture NTLM hashes via LLMNR/NBT-NS poisoning (extra_param = interface)
        dc_ip: Domain controller IP
        domain: Domain name
        username/password: Domain credentials (required for most attacks)
        extra_param: Extra argument (userlist path for spray/asreproast; interface for responder)
        dry_run: True = describe only; False = execute
    """
    impact_map = {
        "kerberoast":     "TGS-REP requests logged as Event ID 4769. Cracking is offline.",
        "asreproast":     "AS-REP requests logged as Event ID 4768. Cracking is offline.",
        "password_spray": "1 attempt per user — avoids lockout. Still logged as Event ID 4625/4776.",
        "secretsdump":    "CRITICAL: DCSync generates Event ID 4662 — high confidence SIEM/EDR alert.",
        "bloodhound":     "Extensive LDAP queries — Event ID 4662, may trigger EDR alerts.",
        "responder":      "MITM on subnet — LLMNR/NBT-NS responses, affects all hosts on segment.",
    }
    impact = impact_map.get(attack_type, "Unknown attack type.")

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Attack  : {attack_type}\n"
            f"  DC IP   : {dc_ip}\n"
            f"  Domain  : {domain}\n"
            f"  Auth    : {username or 'not provided'}\n"
            f"  Impact  : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    if attack_type == "kerberoast":
        r = activedirectory.kerberoast(dc_ip, domain, username, password)
    elif attack_type == "asreproast":
        r = activedirectory.asreproast(dc_ip, domain, extra_param)
    elif attack_type == "password_spray":
        r = activedirectory.kerbrute_spray(dc_ip, domain, extra_param, password)
    elif attack_type == "secretsdump":
        r = activedirectory.secretsdump(dc_ip, domain, username, password)
    elif attack_type == "bloodhound":
        r = activedirectory.bloodhound_collect(domain, username, password, dc_ip)
    elif attack_type == "responder":
        iface = extra_param or "eth0"
        r = activedirectory.responder_capture(iface, duration=120)
    else:
        return f"Unknown attack_type '{attack_type}'. Valid: kerberoast, asreproast, password_spray, secretsdump, bloodhound, responder"

    output = r.get("stdout") or r.get("stderr", "No output")

    if any(kw in output.lower() for kw in ["krb5", "$krb5tgs", "$krb5asrep", "ntlm"]):
        sess.add_finding(
            "critical", f"AD Attack Successful — {attack_type}",
            f"Hashes/credentials captured via {attack_type} on {domain}. Crack offline with hashcat.",
            host=dc_ip, tool=attack_type,
            recommendation="Reset affected passwords, enable AES-only Kerberos, enable pre-authentication.",
        )

    return f"AD Attack ({attack_type}):\n\n{output[:5000]}"


@mcp.tool()
def crackmapexec_smb(
    target: str,
    username: str = "",
    password: str = "",
    domain: str = "",
    action: str = "shares",
    dry_run: bool = True,
) -> str:
    """
    CrackMapExec / NetExec SMB operations.

    Args:
        target: IP, hostname, or CIDR
        username/password: Credentials
        domain: Domain name (optional)
        action: shares | users | groups | pass_pol | sam | lsa | sessions
        dry_run: True = describe only; False = execute

    Tip: Always run action='pass_pol' first to know the lockout threshold
         before attempting any brute force.
    """
    impact_map = {
        "shares":   "Lists SMB shares — logged on target.",
        "users":    "Enumerates domain users via SMB — logged on DC.",
        "groups":   "Enumerates domain groups — logged on DC.",
        "pass_pol": "Reads password policy — important lockout threshold check.",
        "sam":      "Dumps local SAM — requires local admin, generates security events.",
        "lsa":      "Dumps LSA secrets — requires local admin, generates security events.",
        "sessions": "Lists active SMB sessions — low impact.",
    }
    impact = impact_map.get(action, "SMB operation.")

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Action : crackmapexec smb — {action}\n"
            f"  Target : {target}\n"
            f"  Auth   : {domain + chr(92) + username if username else 'none'}\n"
            f"  Impact : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    r = activedirectory.crackmapexec_smb(target, username, password, domain, action)
    return f"CrackMapExec SMB ({action}) on {target}:\n\n{r.get('stdout') or r.get('stderr', '')[:5000]}"


# ── Identity & Credentials ─────────────────────────────────────────────────────

@mcp.tool()
def brute_force(
    target: str,
    service: str,
    userlist: str,
    passlist: str,
    port: int = 0,
    dry_run: bool = True,
) -> str:
    """
    Brute force authentication with Hydra.

    Args:
        target: IP or hostname
        service: ssh | ftp | smb | rdp | telnet | http-get | http-post-form |
                 mysql | mssql | vnc | pop3 | imap
        userlist: Path to username wordlist
        passlist: Path to password wordlist
        port: Override default port (optional)
        dry_run: True = describe only; False = execute

    WARNING: May lock out accounts if domain lockout policy is active.
    ALWAYS check pass_pol with crackmapexec_smb first for AD targets.
    """
    impact = (
        f"Brute force against {service}@{target} — WILL appear in auth logs. "
        f"Account lockout risk if policy is active."
    )

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Action   : Brute force\n"
            f"  Target   : {target}\n"
            f"  Service  : {service}\n"
            f"  Userlist : {userlist}\n"
            f"  Passlist : {passlist}\n"
            f"  Impact   : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    r = identity.hydra_brute(target, service, userlist=userlist, passlist=passlist, port=port)
    output = r.get("stdout") or r.get("stderr", "No output")

    for line in output.splitlines():
        if "login:" in line and "password:" in line:
            try:
                uname = line.split("login:")[1].split("password:")[0].strip()
                pwd = line.split("password:")[1].strip()
                sess.add_credential(target, service, uname, pwd)
                sess.add_finding(
                    "critical", f"Valid credential found — {service}@{target}",
                    f"Username: {uname}  Password: {pwd}",
                    host=target, tool="hydra",
                    recommendation=f"Change {service} password, enable MFA, review account for compromise.",
                )
            except Exception:
                pass

    return f"Brute force ({service}) on {target}:\n\n{output[:5000]}"


@mcp.tool()
def test_credential(
    target: str,
    service: str,
    username: str,
    password: str,
    port: int = 0,
    dry_run: bool = True,
) -> str:
    """
    Test a single credential against a service (single attempt — no lockout risk).

    Args:
        target: IP or hostname
        service: ssh | ftp | smb | rdp | mysql | etc.
        username/password: Credential to test
        dry_run: True = describe only; False = execute
    """
    impact = f"Single authentication attempt against {service}@{target} — logged in auth logs."

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Action   : Credential test\n"
            f"  Target   : {target}\n"
            f"  Service  : {service}\n"
            f"  Username : {username}\n"
            f"  Impact   : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    r = identity.credential_test(target, service, username, password, port)
    output = r.get("stdout") or r.get("stderr", "")

    if "1 of 1 target successfully" in output or ("login:" in output and "password:" in output):
        sess.add_credential(target, service, username, password)
        return f"✓ VALID credential: {username}:{password} on {service}@{target}\n\n{output}"

    return f"✗ Credential invalid or test inconclusive:\n\n{output}"


@mcp.tool()
def crack_hash(
    hash_file: str,
    hash_type: int,
    wordlist: str = "/usr/share/wordlists/rockyou.txt",
    rules: str = "",
    dry_run: bool = True,
) -> str:
    """
    Crack password hashes with hashcat (offline — no network interaction).

    Args:
        hash_file: Path to file with hashes (one per line)
        hash_type: Hashcat mode:
          0     MD5
          100   SHA1
          1000  NTLM (Windows local accounts)
          1800  sha512crypt (Linux /etc/shadow)
          5600  NTLMv2 / Net-NTLMv2 (Responder captures)
          13100 Kerberoast TGS-REP
          18200 AS-REP Roast
          22000 WPA2-PBKDF2
        wordlist: Wordlist path
        rules: Optional hashcat rules, e.g. /usr/share/hashcat/rules/best64.rule
        dry_run: True = describe only; False = execute
    """
    names = {0: "MD5", 100: "SHA1", 1000: "NTLM", 1800: "sha512crypt",
             5600: "NTLMv2", 13100: "Kerberoast TGS", 18200: "AS-REP", 22000: "WPA2"}
    type_name = names.get(hash_type, f"type {hash_type}")
    impact = "Completely offline — high CPU/GPU usage, no network interaction."

    if dry_run:
        return (
            f"[DRY RUN — approval required]\n"
            f"  Action    : Hash cracking\n"
            f"  Hash file : {hash_file}\n"
            f"  Hash type : {hash_type} ({type_name})\n"
            f"  Wordlist  : {wordlist}\n"
            f"  Rules     : {rules or 'none'}\n"
            f"  Impact    : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    r = identity.hashcat_crack(hash_file, hash_type, wordlist, rules)
    return f"Hash cracking ({type_name}):\n\n{r.get('stdout') or r.get('stderr', 'No output')[:5000]}"


@mcp.tool()
def search_exploits(query: str) -> str:
    """
    Search local Exploit-DB (searchsploit) for matching exploits.
    Completely local — no network interaction.

    Args:
        query: Search term, e.g. "Apache 2.4.49" or "MS17-010" or "OpenSSH 7.2"
    """
    r = identity.searchsploit(query)
    return f"Exploit-DB results for '{query}':\n\n{r.get('stdout') or r.get('stderr', 'No results')}"


@mcp.tool()
def run_metasploit_module(
    module: str,
    options: str,
    dry_run: bool = True,
) -> str:
    """
    Run a Metasploit module.

    Args:
        module: Full module path, e.g. exploit/windows/smb/ms17_010_eternalblue
        options: Space-separated KEY=VALUE pairs, e.g. "RHOSTS=192.168.1.10 LHOST=192.168.1.5"
        dry_run: True = describe only; False = execute
    """
    opts_dict = {}
    for pair in options.split():
        if "=" in pair:
            k, v = pair.split("=", 1)
            opts_dict[k] = v

    impact = f"Metasploit module {module} — impact varies; exploitation modules may crash target services."

    if dry_run:
        opts_display = "\n  ".join(f"{k} = {v}" for k, v in opts_dict.items())
        return (
            f"[DRY RUN — approval required]\n"
            f"  Module  : {module}\n"
            f"  Options :\n  {opts_display}\n"
            f"  Impact  : {impact}\n\n"
            f"Call again with dry_run=False to execute."
        )

    r = identity.msf_run_module(module, opts_dict)
    return f"Metasploit {module}:\n\n{r.get('stdout') or r.get('stderr', 'No output')[:5000]}"


# ── Report Generation ──────────────────────────────────────────────────────────

@mcp.tool()
def generate_pentest_report(
    report_type: str = "both",
    output_dir: str = "",
    assessor: str = "Penetration Testing Team",
    organization: str = "",
    also_generate_pdf: bool = True,
) -> str:
    """
    Generate penetration test report(s) from current engagement findings.

    Args:
        report_type: technical | executive | both
        output_dir: Directory for output files (default: ~/Documents)
        assessor: Assessor name
        organization: Client organization (default: engagement name)
        also_generate_pdf: Also generate PDF via docx2pdf (requires LibreOffice on Linux)
    """
    from pathlib import Path

    s = sess.load()
    if not s.get("engagement_name"):
        return "No active engagement. Run start_engagement() first."

    out_dir = Path(output_dir) if output_dir else Path.home() / "Documents"
    out_dir.mkdir(parents=True, exist_ok=True)
    org = organization or s.get("engagement_name", "Client")
    safe_name = "".join(c if c.isalnum() or c in " -_" else "_" for c in s["engagement_name"]).strip()

    results = []

    if report_type in ("technical", "both"):
        path = str(out_dir / f"Technical_Pentest_Report_{safe_name}.docx")
        try:
            rg.generate_technical_report(s, path, assessor=assessor, organization=org)
            results.append(f"Technical report: {path}")
            if also_generate_pdf:
                try:
                    pdf = rg.convert_to_pdf(path)
                    results.append(f"Technical PDF   : {pdf}")
                except Exception as e:
                    results.append(f"PDF failed: {e}")
        except Exception as e:
            results.append(f"Technical report error: {e}")

    if report_type in ("executive", "both"):
        path = str(out_dir / f"Executive_Pentest_Report_{safe_name}.docx")
        try:
            rg.generate_executive_report(s, path, assessor=assessor, organization=org)
            results.append(f"Executive report: {path}")
            if also_generate_pdf:
                try:
                    pdf = rg.convert_to_pdf(path)
                    results.append(f"Executive PDF   : {pdf}")
                except Exception as e:
                    results.append(f"PDF failed: {e}")
        except Exception as e:
            results.append(f"Executive report error: {e}")

    return "\n".join(results)


# ── Entry point ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    mcp.run()
