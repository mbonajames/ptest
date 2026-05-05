"""
Subprocess wrapper for Kali tool execution.
All tool runs go through here for consistent timeout, capture, and session logging.
"""

import shutil
import subprocess
from typing import Optional

import session as sess

DEFAULT_TIMEOUT = 300

TOOL_IMPACT = {
    "nmap":                  "Network scan — generates traffic, may trigger IDS/IPS",
    "masscan":               "Fast port scanner — very noisy, will trigger IDS alerts",
    "nikto":                 "Web vulnerability scanner — many HTTP requests, visible in server logs",
    "gobuster":              "Directory brute force — thousands of HTTP requests, may hit WAF rate limits",
    "ffuf":                  "Web fuzzer — high-speed requests, logged by web servers",
    "sqlmap":                "SQL injection tester — sends crafted payloads, may alter DB data",
    "hydra":                 "Brute force — WILL lock out accounts if lockout policy is active",
    "medusa":                "Brute force — WILL lock out accounts if lockout policy is active",
    "aircrack-ng":           "WPA cracking — offline/passive, no network impact",
    "aireplay-ng":           "WiFi deauth — ACTIVELY disconnects clients from AP",
    "airodump-ng":           "WiFi monitor — passive capture, minimal impact",
    "wifite":                "Automated WiFi attack — includes active deauth attacks",
    "crackmapexec":          "AD/SMB enumeration — logged in DC event logs",
    "netexec":               "AD/SMB enumeration — logged in DC event logs",
    "bloodhound-python":     "AD graph collection — extensive LDAP queries, logged in DC/EDR",
    "kerbrute":              "Kerberos enum — AS-REQ/TGS-REQ logged in DC Security Log",
    "responder":             "LLMNR/NBT-NS poisoning — MITM, affects all hosts on subnet",
    "impacket-secretsdump":  "DCSync — Event ID 4662, SIEM/EDR will almost certainly alert",
    "impacket-GetUserSPNs":  "Kerberoasting — TGS requests logged as Event ID 4769",
    "impacket-GetNPUsers":   "AS-REP roasting — logged as Event ID 4768 on DC",
    "impacket-psexec":       "Remote execution via SMB — creates service, generates events",
    "evil-winrm":            "WinRM remote shell — requires credentials, logged in WinRM logs",
    "searchsploit":          "Exploit-DB search — local only, no network impact",
    "msfconsole":            "Metasploit — impact depends entirely on module used",
    "hashcat":               "Hash cracking — CPU/GPU intensive, completely offline",
    "john":                  "Hash cracking — CPU intensive, completely offline",
    "theHarvester":          "OSINT — queries public sources (Google, Bing, certspotter)",
    "amass":                 "DNS enumeration — queries DNS servers, generates DNS traffic",
    "enum4linux-ng":         "SMB enumeration — moderate noise, logged on target",
    "enum4linux":            "SMB enumeration — moderate noise, logged on target",
    "smbclient":             "SMB file access — logged on target",
    "ldapdomaindump":        "LDAP dump — requires domain credentials, logged on DC",
    "nuclei":                "Vulnerability scanner — crafted HTTP requests, moderate noise",
    "wpscan":                "WordPress scanner — visible in web server logs",
    "dig":                   "DNS lookup — minimal impact, DNS server logs only",
    "whois":                 "WHOIS lookup — queries public WHOIS servers",
    "snmpwalk":              "SNMP enumeration — logged if SNMP audit is enabled",
    "netdiscover":           "ARP-based discovery — sends ARP requests on local network",
    "arp-scan":              "ARP discovery — sends ARP packets on local network",
    "wafw00f":               "WAF detection — sends probe HTTP requests to target",
    "whatweb":               "Web fingerprinting — makes HTTP requests to target",
}


def tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def get_impact(tool_name: str) -> str:
    return TOOL_IMPACT.get(tool_name, f"Unknown tool '{tool_name}' — review before running")


def run(
    tool_name: str,
    args: list,
    timeout: int = DEFAULT_TIMEOUT,
    input_data: Optional[str] = None,
) -> dict:
    if not tool_available(tool_name):
        return {
            "success": False,
            "returncode": -1,
            "stdout": "",
            "stderr": f"'{tool_name}' not found. Install: sudo apt install {tool_name}",
            "command": tool_name,
        }

    cmd = [tool_name] + [str(a) for a in args]
    cmd_str = " ".join(cmd)

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            input=input_data,
        )
        output = result.stdout or result.stderr or "(no output)"
        sess.log_tool(tool_name, cmd_str, output)
        return {
            "success": result.returncode == 0,
            "returncode": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "command": cmd_str,
        }
    except subprocess.TimeoutExpired:
        msg = f"Timed out after {timeout}s"
        sess.log_tool(tool_name, cmd_str, msg)
        return {"success": False, "returncode": -1, "stdout": "", "stderr": msg, "command": cmd_str}
    except Exception as exc:
        msg = str(exc)
        sess.log_tool(tool_name, cmd_str, msg)
        return {"success": False, "returncode": -1, "stdout": "", "stderr": msg, "command": cmd_str}


def run_shell(command: str, timeout: int = DEFAULT_TIMEOUT) -> dict:
    try:
        result = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        output = result.stdout or result.stderr or "(no output)"
        sess.log_tool("shell", command, output)
        return {
            "success": result.returncode == 0,
            "returncode": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "command": command,
        }
    except subprocess.TimeoutExpired:
        return {"success": False, "returncode": -1, "stdout": "", "stderr": f"Timed out after {timeout}s", "command": command}
    except Exception as exc:
        return {"success": False, "returncode": -1, "stdout": "", "stderr": str(exc), "command": command}
