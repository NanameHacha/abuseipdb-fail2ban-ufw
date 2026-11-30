#!/usr/bin/env python3
"""Release unapplied Fail2ban tickets when an SSH failure can be checked again."""

import ipaddress
from pathlib import Path
import sqlite3
import subprocess
import sys
import time


JAIL = "abuseipdb-ssh"
SET_PREFIX = "f2b-abuseipdb-ssh"
STATE_DIR = Path("/var/lib/fail2ban/abuseipdb-ssh-retry")
RETRY_SECONDS = {"pending": 0, "error": 300, "low": 600, "rate-limit": 900}
REQUEUE_LEASE = 30


def client(*args):
    return subprocess.run(
        ["fail2ban-client", *args], capture_output=True, text=True,
        timeout=5, check=True,
    ).stdout


def applied(address):
    return subprocess.run(
        ["ipset", "test", f"{SET_PREFIX}{address.version}", str(address)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
    ).returncode == 0


def migrate(db, now):
    applied = set()
    for version in (4, 6):
        name = f"{SET_PREFIX}{version}"
        saved = subprocess.run(
            ["ipset", "save", name], capture_output=True, text=True,
            timeout=10, check=True,
        ).stdout
        for line in saved.splitlines():
            fields = line.split()
            if len(fields) >= 3 and fields[:2] == ["add", name]:
                applied.add(str(ipaddress.ip_address(fields[2])))
    pending = {str(ipaddress.ip_address(ip)) for ip in client("get", JAIL, "banip").split()}
    db.executemany(
        "INSERT OR IGNORE INTO retry VALUES (?, ?)",
        ((ip, now) for ip in pending - applied),
    )


def run(command, args):
    if command == "ignore" and args[1] == "1":
        return 1
    now = int(time.time())
    STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    with sqlite3.connect(STATE_DIR / "state.sqlite3") as db:
        db.execute("CREATE TABLE IF NOT EXISTS retry (ip TEXT PRIMARY KEY, retry_at INTEGER NOT NULL)")
        if command == "migrate":
            migrate(db, now)
            return 0
        address = ipaddress.ip_address(args[0])
        ip = str(address)
        if command == "mark":
            reason = args[1]
            subjects = (ip, "*") if reason == "rate-limit" else (ip,)
            retry_at = now + RETRY_SECONDS[reason]
            db.executemany(
                "INSERT INTO retry VALUES (?, ?) ON CONFLICT(ip) DO UPDATE SET "
                "retry_at = MAX(retry.retry_at, excluded.retry_at)",
                ((subject, retry_at) for subject in subjects),
            )
            return 0
        if command == "resolved":
            db.execute("DELETE FROM retry WHERE ip = ?", (ip,))
            return 0
        if command == "can-query":
            pending = db.execute("SELECT retry_at FROM retry WHERE ip = '*'").fetchone()
            return int(pending is not None and pending[0] > now)
        if command == "requeue":
            lease = int(args[1])
            if applied(address):
                return 0
            try:
                client("set", JAIL, "unbanip", ip)
                client("set", JAIL, "attempt", ip)
            except subprocess.SubprocessError:
                db.execute("UPDATE retry SET retry_at = ? WHERE ip = ? AND retry_at = ?", (now, ip, lease))
                return 2
            db.execute("DELETE FROM retry WHERE ip = ? AND retry_at = ?", (ip, lease))
            return 0
        if command != "ignore":
            raise ValueError(f"unknown command {command}")
        records = dict(db.execute("SELECT ip, retry_at FROM retry WHERE ip IN (?, '*')", (ip,)))

    if applied(address) or any(retry_at > now for retry_at in records.values()):
        return 0
    if ip not in records:
        return 1
    lease = now + REQUEUE_LEASE
    with sqlite3.connect(STATE_DIR / "state.sqlite3") as db:
        updated = db.execute(
            "UPDATE retry SET retry_at = ? WHERE ip = ? AND retry_at <= ?",
            (lease, ip, now),
        ).rowcount
    if updated:
        # Fail2ban holds its action command lock while running ignorecommand.
        subprocess.Popen(
            [sys.executable, __file__, "requeue", ip, str(lease)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True,
        )
    return 0


if __name__ == "__main__":
    operation = sys.argv[1]
    try:
        sys.exit(run(operation, sys.argv[2:]))
    except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as error:
        print(f"abuseipdb-retry: {error}", file=sys.stderr)
        sys.exit(0 if operation == "ignore" else 2)
