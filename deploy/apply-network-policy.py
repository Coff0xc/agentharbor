#!/usr/bin/env python3
"""Replace one owned nftables table in a single checked transaction."""
import pathlib
import subprocess
import sys

policies = {"egress": ("agentharbor_egress", "standalone-egress.nft"), "host": ("agentharbor_host", "host-firewall.nft")}
if len(sys.argv) != 2 or sys.argv[1] not in policies:
    raise SystemExit("expected egress or host")
table, filename = policies[sys.argv[1]]
source = pathlib.Path(__file__).resolve().parent / filename
exists = subprocess.run(["nft", "list", "table", "inet", table], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
transaction = (f"delete table inet {table}\n" if exists else "") + source.read_text()
subprocess.run(["nft", "--check", "-f", "-"], input=transaction, text=True, check=True)
subprocess.run(["nft", "-f", "-"], input=transaction, text=True, check=True)
