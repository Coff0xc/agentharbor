"""Small operator helper: pinned SSH, file transfer, and explicit shell scripts.

Passwords are not accepted as arguments. Commands are shell-quoted; scripts
must be reviewed local files. Use only for hosts you administer.
"""
import argparse
from pathlib import Path
import shlex
import sys
import time

import paramiko


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--known-hosts", type=Path, required=True)
    sub = parser.add_subparsers(dest="action", required=True)
    run = sub.add_parser("run")
    run.add_argument("command", nargs=argparse.REMAINDER)
    script = sub.add_parser("script")
    script.add_argument("path", type=Path)
    script.add_argument("arguments", nargs="*")
    put = sub.add_parser("put")
    put.add_argument("local", type=Path)
    put.add_argument("remote")
    get = sub.add_parser("get")
    get.add_argument("remote")
    get.add_argument("local", type=Path)
    args = parser.parse_args()
    client = paramiko.SSHClient()
    client.load_host_keys(str(args.known_hosts))
    try:
        client.connect(args.host, port=args.port, username="root", key_filename=str(args.key),
                       look_for_keys=False, allow_agent=False, timeout=15, banner_timeout=15, auth_timeout=15)
        client.get_transport().set_keepalive(30)
        if args.action in {"put", "get"}:
            sftp = client.open_sftp()
            try:
                if args.action == "put":
                    sftp.put(str(args.local), args.remote)
                else:
                    args.local.parent.mkdir(parents=True, exist_ok=True)
                    sftp.get(args.remote, str(args.local))
            finally:
                sftp.close()
            print("Transfer completed")
            return
        channel = client.get_transport().open_session(timeout=15)
        if args.action == "script":
            channel.exec_command("bash -s -- " + shlex.join(args.arguments))
            channel.sendall(args.path.read_bytes().replace(b"\r\n", b"\n"))
        else:
            if not args.command:
                raise ValueError("A command is required")
            channel.exec_command(shlex.join(args.command))
        channel.shutdown_write()
        while True:
            if channel.recv_ready():
                sys.stdout.buffer.write(channel.recv(65536))
                sys.stdout.buffer.flush()
            if channel.recv_stderr_ready():
                sys.stderr.buffer.write(channel.recv_stderr(65536))
                sys.stderr.buffer.flush()
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                break
            time.sleep(0.05)
        status = channel.recv_exit_status()
        channel.close()
        sys.exit(status)
    finally:
        client.close()


if __name__ == "__main__":
    main()
