"""Network penetration testing tool wrappers."""

import re
import session as sess
from tools.executor import run, run_shell


def nmap_scan(target: str, scan_type: str = "basic", ports: str = "", extra_args: str = "") -> dict:
    args = []
    if scan_type == "basic":
        args += ["-sV", "-sC", "--open"]
    elif scan_type == "stealth":
        args += ["-sS", "-sV", "--open"]
    elif scan_type == "full":
        args += ["-sV", "-sC", "-p-", "--open", "-T4"]
    elif scan_type == "udp":
        args += ["-sU", "-sV", "--open", "--top-ports", "200"]
    elif scan_type == "vuln":
        args += ["-sV", "--script=vuln", "--open"]
    elif scan_type == "os":
        args += ["-O", "-sV", "--open"]

    if ports:
        args += ["-p", ports]
    if extra_args:
        args += extra_args.split()
    args.append(target)

    result = run("nmap", args, timeout=600)
    if result["success"] or result["stdout"]:
        _parse_nmap_output(target, result["stdout"])
    return result


def _parse_nmap_output(default_target: str, output: str) -> None:
    current_host = default_target
    for line in output.splitlines():
        m = re.search(r"Nmap scan report for (.+)", line)
        if m:
            info = m.group(1)
            ip_m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)", info)
            if ip_m:
                current_host = ip_m.group(1)
                hostname = info.split(" (")[0].strip()
            else:
                current_host = info.strip()
                hostname = ""
            sess.add_host(current_host, hostname)

        pm = re.match(r"(\d+)/(tcp|udp)\s+open\s+(\S+)(?:\s+(.+))?", line)
        if pm:
            port = int(pm.group(1))
            proto = pm.group(2)
            service = pm.group(3)
            version = (pm.group(4) or "").strip()
            sess.add_port(current_host, port, proto, "open")
            sess.add_service(current_host, port, service, version)


def masscan_scan(target: str, ports: str = "1-65535", rate: int = 1000) -> dict:
    return run("masscan", [target, "-p", ports, "--rate", str(rate), "--open"], timeout=600)


def netdiscover(interface: str = "eth0", range_cidr: str = "") -> dict:
    args = ["-i", interface, "-P"]
    if range_cidr:
        args += ["-r", range_cidr]
    return run("netdiscover", args, timeout=60)


def arp_scan(interface: str = "eth0", target: str = "--localnet") -> dict:
    return run("arp-scan", [f"--interface={interface}", target], timeout=60)


def enum4linux(target: str, options: str = "-A") -> dict:
    args = options.split() + [target]
    result = run("enum4linux-ng", args, timeout=120)
    if not result["success"] and "not found" in result.get("stderr", ""):
        result = run("enum4linux", args, timeout=120)
    return result


def smb_list_shares(target: str, username: str = "", password: str = "") -> dict:
    if username:
        args = [f"//{target}/", "-U", f"{username}%{password}", "-L"]
    else:
        args = [f"//{target}/", "-N", "-L"]
    return run("smbclient", args, timeout=30)


def snmp_walk(target: str, community: str = "public", oid: str = "") -> dict:
    args = ["-v2c", "-c", community, target]
    if oid:
        args.append(oid)
    return run("snmpwalk", args, timeout=60)


def dns_enum(domain: str) -> dict:
    parts = []
    for record in ["A", "AAAA", "MX", "NS", "TXT", "SOA"]:
        r = run("dig", [domain, record, "+noall", "+answer"], timeout=10)
        parts.append(f"=== {record} ===\n{r.get('stdout', '').strip()}")
    return {"success": True, "stdout": "\n".join(parts), "stderr": "", "returncode": 0, "command": "dig"}


def passive_recon(domain: str) -> dict:
    return run(
        "theHarvester",
        ["-d", domain, "-b", "google,bing,duckduckgo,certspotter", "-l", "200"],
        timeout=120,
    )


def whois_lookup(target: str) -> dict:
    return run("whois", [target], timeout=15)


def traceroute(target: str) -> dict:
    return run("traceroute", ["-n", target], timeout=30)
