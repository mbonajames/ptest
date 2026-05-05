"""Web application penetration testing tool wrappers."""

from tools.executor import run


def nikto_scan(url: str, extra_args: str = "") -> dict:
    args = ["-h", url, "-Format", "txt"]
    if extra_args:
        args += extra_args.split()
    return run("nikto", args, timeout=300)


def gobuster_dir(
    url: str,
    wordlist: str = "/usr/share/wordlists/dirb/common.txt",
    extensions: str = "php,html,txt,js,bak,config",
    threads: int = 50,
) -> dict:
    return run(
        "gobuster",
        ["dir", "-u", url, "-w", wordlist, "-x", extensions, "-t", str(threads), "--no-error"],
        timeout=300,
    )


def ffuf_fuzz(url: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt", threads: int = 40) -> dict:
    if "FUZZ" not in url:
        url = url.rstrip("/") + "/FUZZ"
    return run(
        "ffuf",
        ["-u", url, "-w", wordlist, "-t", str(threads), "-mc", "200,201,204,301,302,307,401,403"],
        timeout=300,
    )


def nuclei_scan(target: str, severity: str = "critical,high,medium") -> dict:
    return run("nuclei", ["-u", target, "-severity", severity, "-silent"], timeout=300)


def wpscan(url: str, api_token: str = "", enumerate: str = "vp,vt,u") -> dict:
    args = ["--url", url, "--enumerate", enumerate, "--no-banner"]
    if api_token:
        args += ["--api-token", api_token]
    return run("wpscan", args, timeout=180)


def sqlmap_scan(url: str, data: str = "", level: int = 1, risk: int = 1, extra: str = "") -> dict:
    args = ["-u", url, "--level", str(level), "--risk", str(risk), "--batch", "--smart"]
    if data:
        args += ["--data", data]
    if extra:
        args += extra.split()
    return run("sqlmap", args, timeout=300)


def whatweb(url: str) -> dict:
    return run("whatweb", [url, "--no-errors"], timeout=30)


def wafw00f(url: str) -> dict:
    return run("wafw00f", [url], timeout=30)


def curl_request(url: str, method: str = "GET", headers: str = "", data: str = "") -> dict:
    args = ["-s", "-i", "-X", method.upper(), url]
    if headers:
        for h in headers.split(";"):
            args += ["-H", h.strip()]
    if data:
        args += ["-d", data]
    return run("curl", args, timeout=30)
