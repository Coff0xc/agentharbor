#!/usr/bin/env bash
# Local preflight: what this machine can and cannot prove.
# Exit 0 = required local tools present; 1 = missing required tool.
set -euo pipefail
have() { command -v "$1" >/dev/null 2>&1 && echo true || echo false; }
required_fail=0
go_ok=$(have go);    [ "$go_ok" = true ] || required_fail=1
ssh_ok=$(have ssh);  [ "$ssh_ok" = true ] || required_fail=1
git_ok=$(have git);  [ "$git_ok" = true ] || required_fail=1
docker_ok=$(have docker)
sshpass_ok=$(have sshpass)
go_detail=$(go version 2>/dev/null || echo missing)
ssh_detail=$(ssh -V 2>&1 | head -1 || echo missing)
git_detail=$(git rev-parse --short HEAD 2>/dev/null || echo missing)
docker_detail=$(command -v docker >/dev/null && docker --version || echo "missing -> 01/04/06 PENDING VPS")
sshpass_detail=$(command -v sshpass >/dev/null && echo present || echo "missing -> 07 PENDING VPS")

printf '{"go":{"ok":%s,"detail":"%s"},"ssh":{"ok":%s,"detail":"%s"},"git":{"ok":%s,"detail":"%s"},"docker":{"ok":%s,"detail":"%s"},"sshpass":{"ok":%s,"detail":"%s"},"required_fail":%s}\n' \
  "$go_ok" "$go_detail" "$ssh_ok" "$ssh_detail" "$git_ok" "$git_detail" \
  "$docker_ok" "$docker_detail" "$sshpass_ok" "$sshpass_detail" \
  "$([ "$required_fail" = 0 ] && echo false || echo true)"
exit "$required_fail"
