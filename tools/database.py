"""Database penetration testing tool wrappers."""

from tools.executor import run, run_shell


def nmap_db_scripts(target: str, port: int = 0) -> dict:
    port_arg = str(port) if port else "1433,1521,3306,5432,27017,6379,5984,9200"
    return run(
        "nmap",
        [
            "-sV", "-p", port_arg,
            "--script",
            "ms-sql-info,ms-sql-empty-password,mysql-info,mysql-empty-password,"
            "oracle-tns-version,pgsql-brute,mongodb-info,redis-info",
            "--open", target,
        ],
        timeout=120,
    )


def mssql_client(target: str, port: int = 1433, username: str = "sa", password: str = "", command: str = "") -> dict:
    conn = f"{username}:{password}@{target}:{port}"
    if command:
        return run_shell(f"echo '{command}' | impacket-mssqlclient {conn}", timeout=30)
    return run("impacket-mssqlclient", [conn], timeout=30)


def mysql_probe(target: str, port: int = 3306) -> dict:
    return run(
        "nmap",
        ["-p", str(port), "--script", "mysql-info,mysql-databases,mysql-empty-password,mysql-vuln-cve2012-2122", target],
        timeout=60,
    )


def redis_probe(target: str, port: int = 6379) -> dict:
    return run("nmap", ["-p", str(port), "--script", "redis-info", target], timeout=30)


def mongodb_probe(target: str, port: int = 27017) -> dict:
    return run("nmap", ["-p", str(port), "--script", "mongodb-info,mongodb-databases", target], timeout=30)


def brute_db(target: str, service: str, userlist: str, passlist: str, port: int = 0) -> dict:
    service_ports = {"mssql": 1433, "mysql": 3306, "postgres": 5432, "oracle": 1521}
    if not port:
        port = service_ports.get(service, 0)
    args = ["-L", userlist, "-P", passlist]
    if port:
        args += ["-s", str(port)]
    args += [target, service]
    return run("hydra", args, timeout=300)


def sqlmap_full(url: str, dump: bool = False, db: str = "", table: str = "", extra: str = "") -> dict:
    args = ["-u", url, "--batch", "--smart", "--level", "3", "--risk", "2"]
    if dump:
        args.append("--dump")
    if db:
        args += ["-D", db]
    if table:
        args += ["-T", table]
    if extra:
        args += extra.split()
    return run("sqlmap", args, timeout=600)
