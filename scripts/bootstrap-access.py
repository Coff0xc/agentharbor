"""Install a dedicated deployment key after pinning the SSH server fingerprint.

The bootstrap password is read from the terminal and is never saved. Requires
paramiko and cryptography on the operator workstation; no remote Python needed.
"""
import argparse
import base64
import getpass
import hashlib
import os
from pathlib import Path

import paramiko
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def fingerprint(key):
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


class PinnedHost(paramiko.MissingHostKeyPolicy):
    def __init__(self, expected):
        self.expected = expected

    def missing_host_key(self, client, hostname, key):
        if fingerprint(key) != self.expected:
            raise paramiko.SSHException("Server fingerprint does not match the verified host")
        client.get_host_keys().add(hostname, key.get_name(), key)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--fingerprint", required=True)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--known-hosts", type=Path, required=True)
    args = parser.parse_args()
    args.key.parent.mkdir(parents=True, exist_ok=True)
    if not args.key.exists():
        key = Ed25519PrivateKey.generate()
        raw = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption())
        fd = os.open(args.key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
        public = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        args.key.with_suffix(".pub").write_bytes(public + b" agentharbor-production\n")
    public = args.key.with_suffix(".pub").read_text().strip()
    password = getpass.getpass("Root password (hidden, not saved): ")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(PinnedHost(args.fingerprint))
    try:
        client.connect(args.host, port=args.port, username="root", password=password,
                       look_for_keys=False, allow_agent=False, timeout=15, banner_timeout=15, auth_timeout=15)
        del password
        sftp = client.open_sftp()
        try:
            try:
                sftp.stat("/root/.ssh")
            except FileNotFoundError:
                sftp.mkdir("/root/.ssh", mode=0o700)
            sftp.chmod("/root/.ssh", 0o700)
            try:
                with sftp.open("/root/.ssh/authorized_keys", "r") as stream:
                    current = stream.read().decode()
            except FileNotFoundError:
                current = ""
            if public.split()[1] not in current:
                with sftp.open("/root/.ssh/authorized_keys", "a") as stream:
                    if current and not current.endswith("\n"):
                        stream.write("\n")
                    stream.write("no-agent-forwarding,no-X11-forwarding " + public + "\n")
            sftp.chmod("/root/.ssh/authorized_keys", 0o600)
        finally:
            sftp.close()
        args.known_hosts.parent.mkdir(parents=True, exist_ok=True)
        client.save_host_keys(str(args.known_hosts))
    finally:
        client.close()
    verify = paramiko.SSHClient()
    verify.load_host_keys(str(args.known_hosts))
    try:
        verify.connect(args.host, port=args.port, username="root", key_filename=str(args.key),
                       look_for_keys=False, allow_agent=False, timeout=15)
        _, stdout, _ = verify.exec_command("hostname", timeout=10)
        print("Dedicated key login verified: " + stdout.read(256).decode().strip())
        print("Pinned host fingerprint: " + args.fingerprint)
    finally:
        verify.close()


if __name__ == "__main__":
    main()
