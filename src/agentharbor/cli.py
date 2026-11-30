import argparse
import json
import logging
import os
import secrets
import sqlite3
from pathlib import Path

import uvicorn

from agentharbor.config import Settings
from agentharbor.store import Store


def initialize(destination: Path) -> None:
    lines = {
        "TRAP_ADMIN_TOKEN": secrets.token_urlsafe(48),
        "TRAP_SENSOR_TOKEN": secrets.token_urlsafe(48),
        "TRAP_PRIVACY_KEY": secrets.token_urlsafe(48),
        "TRAP_AUDIT_KEY": secrets.token_urlsafe(48),
        "TRAP_SENSOR_ID": "edge-01",
        "TRAP_LLM_URL": "",
        "TRAP_LLM_MODEL": "",
        "TRAP_LLM_KEY": "",
        "TRAP_LLM_ALLOW_HTTP": "false",
        "TRAP_LLM_DAILY_CALLS": "200",
        "TRAP_LLM_SESSION_CALLS": "3",
    }
    # O_EXCL prevents silently rotating live deployment secrets.
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
        stream.write(
            "# Keep private; administrator token is used only through the management interface.\n"
        )
        stream.write("\n".join(f"{key}={value}" for key, value in lines.items()) + "\n")


def restore(source: Path, destination: Path) -> None:
    if not source.is_file() or destination.exists():
        raise ValueError("Source must exist and destination must be empty")
    incoming = sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)
    try:
        if incoming.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("Backup integrity check failed")
        if incoming.execute("PRAGMA user_version").fetchone()[0] not in (1, 2):
            raise ValueError("Backup schema is not supported by this release")
        destination.parent.mkdir(parents=True, exist_ok=True)
        outgoing = sqlite3.connect(destination)
        try:
            incoming.backup(outgoing)
        finally:
            outgoing.close()
    finally:
        incoming.close()


def main() -> None:
    parser = argparse.ArgumentParser(prog="agentharbor")
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="Generate unique local deployment secrets")
    init.add_argument("--output", type=Path, default=Path(".env"))
    serve = commands.add_parser("serve", help="Start a control or sensor process")
    serve.add_argument("role", choices=["control", "sensor", "terminal"])
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int)
    backup = commands.add_parser(
        "backup", help="Create an online consistent control database backup"
    )
    backup.add_argument("destination", type=Path)
    restore_parser = commands.add_parser(
        "restore", help="Restore a backup into an empty state directory"
    )
    restore_parser.add_argument("source", type=Path)
    commands.add_parser("verify-audit", help="Verify the local audit chain")
    report_parser = commands.add_parser(
        "verify-report", help="Verify an exported investigation page"
    )
    report_parser.add_argument("source", type=Path)
    commands.add_parser("terminal-health", help="Check terminal listener and durable delivery")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    logging.getLogger("asyncssh").setLevel(logging.CRITICAL)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    try:
        if args.command == "init":
            initialize(args.output)
            print(
                f"Created {args.output}. Read TRAP_ADMIN_TOKEN locally to sign in; "
                "no secrets printed."
            )
            return
        settings = Settings()
        if args.command == "terminal-health":
            from agentharbor.terminal_boot import health

            parser.exit(0 if health(settings) else 1)
        if args.command == "serve":
            if args.role == "terminal":
                from agentharbor.terminal_boot import serve as serve_terminal

                serve_terminal(settings)
                return
            if args.role == "control":
                from agentharbor.control import create_control

                app = create_control(settings)
            else:
                from agentharbor.sensor import create_sensor

                app = create_sensor(settings)
            uvicorn.run(
                app,
                host=args.host,
                port=args.port or (9000 if args.role == "control" else 8080),
                access_log=False,
                proxy_headers=False,
                server_header=False,
                limit_concurrency=128,
                timeout_keep_alive=5,
            )
            return
        settings.require_secrets("control")
        if args.command == "verify-report":
            from agentharbor.evidence import verify_report

            with args.source.open("rb") as stream:
                encoded = stream.read(8 * 1024 * 1024 + 1)
            if len(encoded) > 8 * 1024 * 1024:
                raise ValueError("Investigation page exceeds size limit")
            report = json.loads(encoded)
            if not isinstance(report, dict) or not verify_report(
                settings.audit_key.get_secret_value().encode(), report
            ):
                raise ValueError("Report integrity check failed")
            print(
                "Report signature verified. Node observations and AI attribution remain unverified."
            )
            return
        store = Store(settings.state_dir / "control.db", settings.audit_key.get_secret_value())
        if args.command == "restore":
            restore(args.source.resolve(), store.path)
            print("Restored database. Retain the original audit key to verify its chain.")
            return
        if not store.path.exists():
            raise ValueError("Control database does not exist")
        if args.command == "backup":
            store.backup(args.destination)
            print("Created consistent database backup. Protect it and back up .env separately.")
        elif args.command == "verify-audit":
            if not store.verify_audit():
                raise ValueError("Audit verification failed")
            print(
                "Audit chain verified; external checkpoints are needed to detect tail truncation."
            )
    except (ValueError, OSError, sqlite3.Error):
        parser.exit(
            1,
            (
                "Operation failed. Check configuration, permissions, databa"
                "se compatibility, and destination existence.\n"
            ),
        )
