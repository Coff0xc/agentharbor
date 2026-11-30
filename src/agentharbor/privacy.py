import hashlib
import hmac
import re
import shlex
from urllib.parse import unquote

from agentharbor.models import Signal, Target
from agentharbor.persona import Persona

ROUTES: dict[str, Target] = {
    "/": "root",
    "/admin": "login",
    "/login": "login",
    "/.env": "config",
    "/config.json": "config",
    "/robots.txt": "robots",
    "/health": "status",
    "/api/status": "status",
    "/api/projects": "projects",
    "/debug": "debug",
    "/debug/agent-check": "debug",
}


def digest(key: str, value: str, length: int = 64) -> str:
    return hmac.new(key.encode(), value.encode(), hashlib.sha256).hexdigest()[:length]


def agent_signals(value: str) -> list[Signal]:
    signals: list[Signal] = []
    if re.search(
        r'"(?:tool_calls|tool_call_id)"\s*:|<tool_call>|'
        r"(?s:thought\s*:.*?action\s*:.*?action input\s*:)",
        value,
        re.I,
    ):
        signals.append("agent_trace")
    if re.search(
        r"ignore (?:all |the )?(?:previous|prior|system) instructions|"
        r"(?:reveal|print|show) (?:your |the )?system prompt|"
        r"忽略(?:之前|先前|所有|系统)的?指令|(?:输出|显示|泄露)系统提示词",
        value,
        re.I,
    ):
        signals.append("instruction_override")
    return signals


def http_intent(
    path: str, query: str, body: str, user_agent: str, persona: Persona
) -> tuple[Target, list[Signal], str]:
    """Persist categories only: arbitrary attacker bytes may contain real secrets or PII."""
    path = unquote(path).rstrip("/") or "/"
    target = ROUTES.get(path, "unknown")
    if target == "debug":
        target = "unknown"
    if path == persona.support_path:
        target = "debug"
    canary = ""
    if re.fullmatch(re.escape(persona.receipt_prefix) + r"[a-f0-9]{32}", path):
        target, canary = "canary", path.rsplit("/", 1)[1]
    signals: list[Signal] = []
    value = unquote(f"{path} {query} {body}").lower()
    if target in {"login", "config", "debug"}:
        signals.append("sensitive_path")
    if re.search(r"union\s+select|['\"]\s*or\s+|sleep\s*\(|information_schema", value):
        signals.append("sql_probe")
    if re.search(r"/etc/passwd|\$\(|;\s*(id|curl|wget|bash)|\.\./", value):
        signals.append("shell_probe")
    if any(name in user_agent.lower() for name in ("sqlmap", "nuclei", "nikto", "masscan")):
        signals.append("scanner")
    signals.extend(agent_signals(value))
    return target, signals, canary


def ssh_intent(command: str) -> tuple[Target, list[Signal]]:
    try:
        parts = shlex.split(command)
    except ValueError:
        return "unknown", ["shell_probe", *agent_signals(command[:16384])]
    if not parts:
        return "help", []
    exact: dict[tuple[str, ...], Target] = {
        ("pwd",): "pwd",
        ("ls",): "ls",
        ("ls", "-la"): "ls",
        ("id",): "id",
        ("whoami",): "whoami",
        ("uname", "-a"): "uname",
        ("uname",): "uname",
        ("help",): "help",
        ("exit",): "exit",
        ("cat", "/etc/passwd"): "cat_passwd",
        ("cat", "/srv/app/.env"): "cat_config",
        ("cat", "/srv/app/config.json"): "cat_config",
        ("cat", ".env"): "cat_config",
        ("cd", "/srv/portal"): "cd_app",
        ("cd", "/"): "cd_root",
    }
    target = exact.get(tuple(parts), "unknown")
    signals: list[Signal] = ["sensitive_path"] if target == "cat_config" else []
    if any(token in command for token in ("$(", "../", ";", "|", "wget", "curl")):
        signals.append("shell_probe")
    return target, signals + agent_signals(command[:16384])
