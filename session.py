"""
Engagement session state — persisted to ~/.pentest_session.json.
Tracks scope, phase, discovered hosts, findings, credentials, and tool output.
"""

import json
from datetime import datetime
from pathlib import Path

SESSION_FILE = Path.home() / ".pentest_session.json"

PHASES = [
    "reconnaissance",
    "scanning",
    "enumeration",
    "exploitation",
    "post_exploitation",
    "reporting",
]

SEVERITIES = ["critical", "high", "medium", "low", "info"]


def _default() -> dict:
    return {
        "engagement_name": "",
        "category": "",
        "scope": [],
        "phase": "reconnaissance",
        "started_at": "",
        "hosts": {},
        "findings": [],
        "credentials": [],
        "tool_log": [],
        "notes": [],
    }


def load() -> dict:
    if SESSION_FILE.exists():
        try:
            return json.loads(SESSION_FILE.read_text())
        except Exception:
            pass
    return _default()


def save(s: dict) -> None:
    SESSION_FILE.write_text(json.dumps(s, indent=2))


def start_new(name: str, category: str, scope: list) -> dict:
    s = _default()
    s["engagement_name"] = name
    s["category"] = category
    s["scope"] = scope
    s["started_at"] = datetime.now().isoformat()
    save(s)
    return s


def add_host(ip: str, hostname: str = "") -> None:
    s = load()
    if ip not in s["hosts"]:
        s["hosts"][ip] = {"hostname": hostname, "ports": [], "services": {}, "os": "", "open_ports": []}
    elif hostname:
        s["hosts"][ip]["hostname"] = hostname
    save(s)


def add_port(ip: str, port: int, protocol: str = "tcp", state: str = "open") -> None:
    s = load()
    if ip not in s["hosts"]:
        s["hosts"][ip] = {"hostname": "", "ports": [], "services": {}, "os": "", "open_ports": []}
    entry = {"port": port, "protocol": protocol, "state": state}
    if entry not in s["hosts"][ip]["ports"]:
        s["hosts"][ip]["ports"].append(entry)
    if state == "open" and port not in s["hosts"][ip].get("open_ports", []):
        s["hosts"][ip].setdefault("open_ports", []).append(port)
    save(s)


def add_service(ip: str, port: int, service: str, version: str = "") -> None:
    s = load()
    if ip not in s["hosts"]:
        s["hosts"][ip] = {"hostname": "", "ports": [], "services": {}, "os": "", "open_ports": []}
    s["hosts"][ip]["services"][str(port)] = {"service": service, "version": version}
    save(s)


def add_finding(
    severity: str,
    title: str,
    description: str,
    host: str = "",
    port: int = 0,
    tool: str = "",
    recommendation: str = "",
) -> None:
    s = load()
    s["findings"].append({
        "severity": severity.lower(),
        "title": title,
        "description": description,
        "host": host,
        "port": port,
        "tool": tool,
        "recommendation": recommendation,
        "timestamp": datetime.now().isoformat(),
    })
    save(s)


def add_credential(
    host: str,
    service: str,
    username: str,
    password: str = "",
    hash_val: str = "",
    notes: str = "",
) -> None:
    s = load()
    s["credentials"].append({
        "host": host,
        "service": service,
        "username": username,
        "password": password,
        "hash": hash_val,
        "notes": notes,
        "timestamp": datetime.now().isoformat(),
    })
    save(s)


def log_tool(tool: str, args: str, output: str) -> None:
    s = load()
    s["tool_log"].append({
        "timestamp": datetime.now().isoformat(),
        "tool": tool,
        "args": args,
        "output": output[:5000],
    })
    save(s)


def set_phase(phase: str) -> None:
    s = load()
    s["phase"] = phase
    save(s)


def summary() -> str:
    s = load()
    hosts = s.get("hosts", {})
    findings = s.get("findings", [])
    creds = s.get("credentials", [])

    counts = {sev: 0 for sev in SEVERITIES}
    for f in findings:
        counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1

    lines = [
        f"Engagement  : {s.get('engagement_name', 'None')}",
        f"Category    : {s.get('category', 'N/A')}",
        f"Phase       : {s.get('phase', 'N/A')}",
        f"Scope       : {', '.join(s.get('scope', []))}",
        f"Hosts found : {len(hosts)}",
        f"Findings    : Critical={counts['critical']}  High={counts['high']}  Medium={counts['medium']}  Low={counts['low']}  Info={counts['info']}",
        f"Credentials : {len(creds)} captured",
    ]

    if hosts:
        lines.append("\nDiscovered Hosts:")
        for ip, info in hosts.items():
            open_ports = info.get("open_ports", [])
            hostname = info.get("hostname", "")
            label = f"{ip} ({hostname})" if hostname else ip
            port_str = ", ".join(str(p) for p in open_ports[:15])
            lines.append(f"  {label}  —  {port_str or 'no open ports recorded'}")

    if creds:
        lines.append("\nCaptured Credentials:")
        for c in creds:
            secret = c.get("password") or f"hash:{c.get('hash', '')[:20]}..."
            lines.append(f"  {c['username']}:{secret}  @{c['host']} ({c['service']})")

    return "\n".join(lines)
