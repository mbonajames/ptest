"""Identity and credential testing tool wrappers."""

from tools.executor import run, run_shell


def hydra_brute(
    target: str,
    service: str,
    userlist: str = "",
    passlist: str = "",
    username: str = "",
    password: str = "",
    port: int = 0,
    extra: str = "",
) -> dict:
    args = ["-t", "16"]
    if username:
        args += ["-l", username]
    elif userlist:
        args += ["-L", userlist]
    if password:
        args += ["-p", password]
    elif passlist:
        args += ["-P", passlist]
    if port:
        args += ["-s", str(port)]
    if extra:
        args += extra.split()
    args += [target, service]
    return run("hydra", args, timeout=600)


def medusa_brute(
    target: str,
    service: str,
    userlist: str = "",
    passlist: str = "",
    username: str = "",
    password: str = "",
    threads: int = 16,
) -> dict:
    args = ["-h", target, "-M", service, "-t", str(threads)]
    if username:
        args += ["-u", username]
    elif userlist:
        args += ["-U", userlist]
    if password:
        args += ["-p", password]
    elif passlist:
        args += ["-P", passlist]
    return run("medusa", args, timeout=600)


def hashcat_crack(
    hash_file: str,
    hash_type: int,
    wordlist: str = "/usr/share/wordlists/rockyou.txt",
    rules: str = "",
    attack_mode: int = 0,
) -> dict:
    args = ["-m", str(hash_type), "-a", str(attack_mode), hash_file, wordlist]
    if rules:
        args += ["-r", rules]
    args += ["--force", "--status", "--status-timer=30"]
    return run("hashcat", args, timeout=3600)


def john_crack(
    hash_file: str,
    wordlist: str = "/usr/share/wordlists/rockyou.txt",
    format_str: str = "",
    rules: bool = True,
) -> dict:
    args = [f"--wordlist={wordlist}"]
    if format_str:
        args += [f"--format={format_str}"]
    if rules:
        args += ["--rules"]
    args.append(hash_file)
    return run("john", args, timeout=3600)


def john_show(hash_file: str, format_str: str = "") -> dict:
    args = ["--show"]
    if format_str:
        args += [f"--format={format_str}"]
    args.append(hash_file)
    return run("john", args, timeout=10)


def credential_test(target: str, service: str, username: str, password: str, port: int = 0) -> dict:
    args = ["-l", username, "-p", password, "-t", "1"]
    if port:
        args += ["-s", str(port)]
    args += [target, service]
    return run("hydra", args, timeout=30)


def searchsploit(query: str, exact: bool = False) -> dict:
    args = [query]
    if exact:
        args = ["-e"] + args
    return run("searchsploit", args, timeout=15)


def msf_search(module_query: str) -> dict:
    cmd = f'msfconsole -q -x "search {module_query}; exit"'
    return run_shell(cmd, timeout=60)


def msf_run_module(module: str, options: dict) -> dict:
    option_lines = "\n".join(f"set {k} {v}" for k, v in options.items())
    rc = f"use {module}\n{option_lines}\nrun\nexit\n"
    rc_path = "/tmp/msf_auto.rc"
    with open(rc_path, "w") as f:
        f.write(rc)
    return run_shell(f"msfconsole -q -r {rc_path}", timeout=120)
