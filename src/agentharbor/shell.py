"""Bounded shell semantics over synthetic data; no host execution or filesystem access."""

# ruff: noqa: S108

import fnmatch
import posixpath
import re
import shlex
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from uuid import uuid4

from agentharbor.persona import Persona

INPUT_BYTES = 1024
OUTPUT_BYTES = 2048
FILE_BYTES = 8192
TREE_BYTES = 65536
MAX_ENTRIES = 256
EXPANDED_TOKEN_BYTES = 8192
EXPANDED_COMMAND_BYTES = 65536
ENV_VALUE_BYTES = 4096
ENV_BYTES = 16384
CWD_BYTES = 256


class ExpansionLimitError(ValueError):
    pass


def visible(value: str) -> str:
    return "".join(char if char.isprintable() or char in "\n\t" else "�" for char in value)


def clip(value: str, size: int) -> str:
    return value.encode("utf-8", errors="replace")[:size].decode("utf-8", errors="ignore")


@dataclass
class CommandResult:
    stdout: str = ""
    stderr: str = ""
    status: int = 0
    close: bool = False
    truncated: bool = False

    def bounded(self) -> "CommandResult":
        self.stdout, self.stderr = visible(self.stdout), visible(self.stderr)
        total = len((self.stdout + self.stderr).encode())
        if total > OUTPUT_BYTES:
            self.stdout = clip(self.stdout, OUTPUT_BYTES - 80)
            self.stderr = clip(self.stderr, OUTPUT_BYTES - 80 - len(self.stdout.encode()))
            self.stderr += "\nOutput limit reached.\n"
            self.truncated = True
        return self


class VirtualTree:
    def __init__(self, persona: Persona):
        self.files = {path: value.decode() for path, value in persona.files().items()}
        self.dirs = {
            "/",
            "/tmp",
            "/var/tmp",
            "/proc",
            "/sys",
            "/dev",
            "/run",
            "/bin",
            "/sbin",
            "/usr/bin",
            "/usr/local/bin",
            "/root",
            "/home/deploy",
            "/var/www",
        }
        for path in self.files:
            parent = posixpath.dirname(path)
            while parent != "/":
                self.dirs.add(parent)
                parent = posixpath.dirname(parent)
        self.base_files = frozenset(self.files)

    def writable(self, path: str, username: str) -> bool:
        roots = ["/tmp", "/var/tmp", "/root" if username == "root" else "/home/deploy"]
        return path not in self.base_files and any(path.startswith(root + "/") for root in roots)

    def write(self, path: str, value: str, username: str, append: bool = False) -> None:
        if not self.writable(path, username):
            raise PermissionError(path)
        if path in self.dirs:
            raise IsADirectoryError(path)
        if posixpath.dirname(path) not in self.dirs:
            raise FileNotFoundError(path)
        updated = (self.files.get(path, "") if append else "") + value
        size = sum(len(text.encode()) for text in self.files.values())
        size += len(updated.encode()) - len(self.files.get(path, "").encode())
        if len(updated.encode()) > FILE_BYTES or size > TREE_BYTES:
            raise OSError("Virtual storage quota exceeded")
        if path not in self.files and len(self.dirs) + len(self.files) >= MAX_ENTRIES:
            raise OSError("Virtual entry quota exceeded")
        self.files[path] = updated

    def read(self, path: str) -> str:
        if path in self.dirs:
            raise IsADirectoryError(path)
        if path not in self.files:
            raise FileNotFoundError(path)
        return self.files[path]


class VirtualShell:
    def __init__(
        self,
        persona: Persona,
        tree: VirtualTree,
        username: str,
        fetch: Callable[[list[str]], Awaitable[CommandResult]],
    ):
        self.persona, self.tree, self.username, self.fetch = persona, tree, username, fetch
        self.home = "/root" if username == "root" else "/home/deploy"
        self.cwd = self.home
        self.env = {
            "HOME": self.home,
            "USER": username,
            "LOGNAME": username,
            "SHELL": "/bin/bash",
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOSTNAME": persona.hostname,
            "LANG": "C.UTF-8",
        }
        self.status = 0
        self.channel_id = uuid4().hex

    def path(self, value: str) -> str:
        if value == "~" or value.startswith("~/"):
            value = self.home + value[1:]
        return posixpath.normpath(posixpath.join(self.cwd, value))

    def prompt(self) -> str:
        cwd = "~" + self.cwd[len(self.home) :] if self.cwd.startswith(self.home) else self.cwd
        suffix = "#" if self.username == "root" else "$"
        return f"{self.username}@{self.persona.hostname}:{cwd}{suffix} "

    def tokenize(self, command: str) -> list[str]:
        pattern = re.compile(
            r"""(?:[^\s;&|<>'"\\]|\\.|'[^']*'|"(?:[^"\\]|\\.)*")+|&&|\|\||>>|[;&|<>]"""
        )
        words: list[str] = []
        position = 0
        while position < len(command):
            if command[position] in " \t":
                position += 1
                continue
            if command[position] == "#":
                break
            if command[position] == "\n":
                if words and words[-1] != ";":
                    words.append(";")
                position += 1
                continue
            match = pattern.match(command, position)
            if match is None:
                raise ValueError("Invalid shell token")
            raw = match[0]
            position = match.end()
            if raw in {"&&", "||", ">>", ";", "&", "|", "<", ">"}:
                words.append(raw)
                continue
            # Preserve literal variables in single quotes and escaped dollar signs.
            raw = re.sub(r"'[^']*'", lambda m: m[0].replace("$", "\x01"), raw)
            raw = raw.replace("\\$", "\x01")
            text = shlex.split(raw)[0]
            # Operators and quoted operator text must remain distinct after shlex removes quotes.
            words.append("\x00" + text)
        return words

    def expand(self, value: str, remaining: list[int]) -> str:
        limit = min(EXPANDED_TOKEN_BYTES, remaining[0])
        parts: list[str] = []
        size = 0

        def append_text(text: str) -> None:
            nonlocal size
            text_size = len(text.encode())
            if text_size > limit - size:
                raise ExpansionLimitError
            parts.append(text)
            size += text_size

        position = 0
        for match in re.finditer(r"\$([A-Za-z_][A-Za-z0-9_]*|\?)", value):
            append_text(value[position : match.start()])
            append_text(str(self.status) if match[1] == "?" else self.env.get(match[1], ""))
            position = match.end()
        append_text(value[position:])
        remaining[0] -= size
        return "".join(parts).replace("\x01", "$")

    def set_env(self, key: str, text: str) -> str | None:
        if len(self.env) >= 32 and key not in self.env:
            return "variable limit reached"
        if len(text.encode()) > ENV_VALUE_BYTES:
            return "environment byte limit reached"
        total = len(key.encode()) + len(text.encode())
        total += sum(
            len(name.encode()) + len(current.encode())
            for name, current in self.env.items()
            if name != key
        )
        if total > ENV_BYTES:
            return "environment byte limit reached"
        self.env[key] = text
        return None

    async def execute(self, command: str) -> CommandResult:
        if len(command.encode()) > INPUT_BYTES or any(
            not char.isprintable() and char not in "\t\n" for char in command
        ):
            self.status = 2
            return CommandResult(stderr="bash: input limit or encoding rejected\n", status=2)
        if re.search(r"\$\(|`|\$\{|<<|[(){}]", command):
            self.status = 2
            return CommandResult(stderr="bash: unsupported shell expression\n", status=2)
        try:
            tokens = self.tokenize(command)
            if len(tokens) > 128:
                raise ValueError("Too many tokens")
            groups: list[tuple[list[str], str]] = []
            part: list[str] = []
            for word in tokens:
                if word in {";", "&&", "||"}:
                    if not part:
                        raise ValueError("Empty command")
                    groups.append((part, word))
                    part = []
                else:
                    part.append(word)
            if part:
                groups.append((part, ""))
            elif groups and groups[-1][1] != ";":
                raise ValueError("Incomplete command")
            if len(groups) > 16:
                raise ValueError("Too many commands")
            result = CommandResult()
            previous = ";"
            remaining = [EXPANDED_COMMAND_BYTES]
            for arguments, separator in groups:
                if (previous != "&&" or result.status == 0) and (
                    previous != "||" or result.status != 0
                ):
                    current = await self.pipeline(arguments, remaining)
                    result.stdout += current.stdout
                    result.stderr += current.stderr
                    result.status, result.close = current.status, current.close
                    self.status = current.status
                    result.truncated |= current.truncated
                    if result.close:
                        break
                previous = separator
            self.status = result.status
            return result.bounded()
        except ExpansionLimitError:
            self.status = 2
            return CommandResult(stderr="bash: expansion limit reached\n", status=2)
        except ValueError:
            self.status = 2
            return CommandResult(stderr="bash: syntax error\n", status=2)

    async def pipeline(self, tokens: list[str], remaining: list[int]) -> CommandResult:
        parts: list[list[str]] = [[]]
        for word in tokens:
            if word == "|":
                parts.append([])
            elif word == "&" or word in {";;", "|||", "<<<"}:
                raise ValueError("Unsupported operator")
            else:
                parts[-1].append(word)
        if len(parts) > 8 or any(not part for part in parts):
            raise ValueError("Invalid pipeline")
        incoming, errors = "", ""
        truncated = False
        for part in parts:
            args, output, append = [], "", False
            index = 0
            try:
                while index < len(part):
                    word = part[index]
                    if word in {">", ">>", "<"}:
                        if index + 1 == len(part):
                            raise ValueError("Missing redirect")
                        if not part[index + 1].startswith("\x00"):
                            raise ValueError("Invalid redirect")
                        destination = self.path(self.expand(part[index + 1][1:], remaining))
                        if word == "<":
                            incoming = self.tree.read(destination)
                        else:
                            output, append = destination, word == ">>"
                        index += 2
                        continue
                    if not word.startswith("\x00"):
                        raise ValueError("Unexpected operator")
                    args.append(self.expand(word[1:], remaining))
                    index += 1
                if not args:
                    raise ValueError("Missing command")
                result = (await self.run(args, incoming)).bounded()
                if output and result.status == 0:
                    self.tree.write(output, result.stdout, self.username, append)
                    result.stdout = ""
                incoming = result.stdout
                errors += result.stderr
                truncated |= result.truncated
            except (OSError, ValueError) as exc:
                if isinstance(exc, ValueError):
                    raise
                return self.file_error(args[0] if args else "bash", exc)
        return CommandResult(incoming, errors, result.status, result.close, truncated).bounded()

    def file_error(self, name: str, exc: OSError) -> CommandResult:
        reason = (
            "Permission denied"
            if isinstance(exc, PermissionError)
            else "Is a directory"
            if isinstance(exc, IsADirectoryError)
            else "Not a directory"
            if isinstance(exc, NotADirectoryError)
            else "No such file or directory"
            if isinstance(exc, FileNotFoundError)
            else "Virtual storage quota exceeded"
        )
        return CommandResult(stderr=f"{name}: {reason}\n", status=1)

    async def run(self, args: list[str], incoming: str) -> CommandResult:
        name, rest = posixpath.basename(args[0]), args[1:]
        if args[0].startswith("/") and posixpath.dirname(args[0]) not in {
            "/bin",
            "/usr/bin",
            "/sbin",
            "/usr/sbin",
            "/usr/local/bin",
        }:
            return CommandResult(stderr=f"bash: {args[0]}: No such file or directory\n", status=127)
        if name in {"curl", "wget"}:
            return await self.fetch(args)
        if name in {"ssh", "scp", "nc", "ncat", "ping", "dig", "ftp", "tftp"}:
            return CommandResult(stderr=f"{name}: Network is unreachable\n", status=1)
        if name in {"sh", "bash"} and len(rest) == 2 and rest[0] == "-c":
            return CommandResult(stderr="bash: nested shell unavailable\n", status=2)
        if name in {"true", ":"}:
            return CommandResult()
        if name == "false":
            return CommandResult(status=1)
        if name == "exit":
            code = int(rest[0]) % 256 if rest and rest[0].lstrip("-").isdigit() else self.status
            return CommandResult(status=code, close=True)
        if name == "pwd":
            return CommandResult(self.cwd + "\n")
        if name == "cd":
            path = self.path(rest[0] if rest else self.home)
            if path not in self.tree.dirs:
                raise (
                    NotADirectoryError(path) if path in self.tree.files else FileNotFoundError(path)
                )
            if len(path.encode()) > CWD_BYTES:
                return CommandResult(stderr="cd: directory byte limit reached\n", status=1)
            if error := self.set_env("PWD", path):
                return CommandResult(stderr=f"cd: {error}\n", status=1)
            self.cwd = path
            return CommandResult()
        if name == "hostname":
            return CommandResult(self.persona.hostname + "\n")
        if name == "whoami":
            return CommandResult(self.username + "\n")
        if name == "id":
            uid = 0 if self.username == "root" else 1000
            if rest == ["-u"]:
                return CommandResult(str(uid) + "\n")
            return CommandResult(
                f"uid={uid}({self.username}) gid={uid}({self.username}) "
                f"groups={uid}({self.username})\n"
            )
        if name == "uname":
            release = "6.1.0-28-amd64"
            value = (
                release
                if rest == ["-r"]
                else "x86_64"
                if rest == ["-m"]
                else f"Linux {self.persona.hostname} {release} #1 SMP PREEMPT_DYNAMIC "
                "Debian 6.1.119-1 (2024-11-22) x86_64 GNU/Linux"
                if "-a" in rest
                else "Linux"
            )
            return CommandResult(value + "\n")
        if name in {"echo", "printf"}:
            if name == "echo":
                no_newline = rest[:1] == ["-n"]
                return CommandResult(
                    " ".join(rest[1:] if no_newline else rest) + ("" if no_newline else "\n")
                )
            if not rest:
                return CommandResult(stderr="printf: missing format\n", status=2)
            values = iter(rest[1:])
            text = rest[0].replace("\\n", "\n").replace("\\t", "\t")
            text = re.sub(r"%s|%%", lambda m: "%" if m[0] == "%%" else next(values, ""), text)
            return CommandResult(text)
        if name == "env":
            return CommandResult(
                "".join(f"{key}={value}\n" for key, value in sorted(self.env.items()))
            )
        if name == "export":
            for value in rest:
                key, marker, text = value.partition("=")
                if not marker or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,31}", key):
                    return CommandResult(stderr="export: invalid identifier\n", status=1)
                if error := self.set_env(key, text):
                    return CommandResult(stderr=f"export: {error}\n", status=1)
            return CommandResult()
        if name == "ls":
            paths = [arg for arg in rest if not arg.startswith("-")] or ["."]
            show_all = any("a" in arg for arg in rest if arg.startswith("-"))
            long = any("l" in arg for arg in rest if arg.startswith("-"))
            lines = []
            for path in paths:
                resolved = self.path(path)
                if resolved not in self.tree.dirs and resolved not in self.tree.files:
                    raise FileNotFoundError(resolved)
                entries = (
                    [resolved]
                    if resolved in self.tree.files
                    else sorted(
                        candidate
                        for candidate in self.tree.files.keys() | self.tree.dirs
                        if posixpath.dirname(candidate) == resolved and candidate != resolved
                    )
                )
                if show_all and resolved in self.tree.dirs:
                    entries = [resolved + "/.", resolved + "/..", *entries]
                for item in entries:
                    leaf = posixpath.basename(item)
                    if leaf.startswith(".") and not show_all:
                        continue
                    if long:
                        directory = item in self.tree.dirs or leaf in {".", ".."}
                        size = 4096 if directory else len(self.tree.files[item].encode())
                        lines.append(
                            f"{'drwxr-xr-x' if directory else '-rw-r--r--'} "
                            f"1 root root {size:5d} Nov 13 00:00 {leaf}"
                        )
                    else:
                        lines.append(leaf)
            return CommandResult("\n".join(lines) + ("\n" if lines else ""))
        if name in {"cat", "head", "tail", "wc", "grep"}:
            files = [arg for arg in rest if not arg.startswith("-")]
            count = 10
            if name in {"head", "tail"} and len(rest) >= 2 and rest[0] == "-n":
                if not rest[1].isdigit():
                    return CommandResult(stderr=f"{name}: invalid number of lines\n", status=1)
                count, files = min(int(rest[1]), 256), rest[2:]
            pattern = files.pop(0) if name == "grep" and files else ""
            text = "".join(self.tree.read(self.path(path)) for path in files) if files else incoming
            if name in {"head", "tail"}:
                lines = text.splitlines(keepends=True)
                text = "".join(lines[:count] if name == "head" else lines[-count:] if count else [])
            elif name == "grep":
                if not pattern:
                    return CommandResult(stderr="grep: missing pattern\n", status=2)
                ignore = "-i" in rest
                lines = [
                    line
                    for line in text.splitlines()
                    if (pattern.lower() in line.lower() if ignore else pattern in line)
                ]
                text = "\n".join(lines) + ("\n" if lines else "")
                return CommandResult(text, status=0 if lines else 1)
            elif name == "wc":
                number = (
                    text.count("\n")
                    if "-l" in rest
                    else len(text.split())
                    if "-w" in rest
                    else len(text.encode())
                    if "-c" in rest
                    else None
                )
                text = (
                    str(number)
                    if number is not None
                    else f"{text.count(chr(10))} {len(text.split())} {len(text.encode())}"
                ) + "\n"
            return CommandResult(text)
        if name in {"touch", "mkdir", "rm"}:
            paths = [value for value in rest if not value.startswith("-")]
            if not paths:
                return CommandResult(stderr=f"{name}: missing operand\n", status=1)
            for value in paths:
                path = self.path(value)
                if not self.tree.writable(path, self.username):
                    raise PermissionError(path)
                if name == "touch":
                    self.tree.write(path, "", self.username, append=True)
                elif name == "mkdir":
                    pending = [path]
                    if "-p" in rest:
                        while posixpath.dirname(pending[-1]) not in self.tree.dirs:
                            pending.append(posixpath.dirname(pending[-1]))
                    if any(not self.tree.writable(item, self.username) for item in pending):
                        raise PermissionError(path)
                    if posixpath.dirname(pending[-1]) not in self.tree.dirs:
                        raise FileNotFoundError(path)
                    if len(self.tree.dirs) + len(self.tree.files) + len(pending) > MAX_ENTRIES:
                        raise OSError("Virtual entry quota exceeded")
                    if any(item in self.tree.files for item in pending):
                        raise NotADirectoryError(path)
                    self.tree.dirs.update(pending)
                elif path in self.tree.files:
                    del self.tree.files[path]
                elif path in self.tree.dirs:
                    children = {
                        item
                        for item in self.tree.files.keys() | self.tree.dirs
                        if item.startswith(path + "/")
                    }
                    if "-r" not in rest and "-rf" not in rest:
                        raise IsADirectoryError(path)
                    for child in children | {path}:
                        self.tree.files.pop(child, None)
                        self.tree.dirs.discard(child)
                elif "-f" not in rest and "-rf" not in rest:
                    raise FileNotFoundError(path)
            return CommandResult()
        if name == "find":
            root = self.path(rest[0] if rest else ".")
            pattern = (
                rest[rest.index("-name") + 1] if "-name" in rest and rest[-1] != "-name" else "*"
            )
            if root not in self.tree.dirs and root not in self.tree.files:
                raise FileNotFoundError(root)
            paths = sorted(
                item
                for item in self.tree.files.keys() | self.tree.dirs
                if (item == root or item.startswith(root.rstrip("/") + "/"))
                and fnmatch.fnmatchcase(posixpath.basename(item), pattern)
            )
            return CommandResult("\n".join(paths) + "\n")
        if name == "ps":
            return CommandResult(
                "  PID TTY          TIME CMD\n"
                "    1 ?        00:00:01 systemd\n"
                "  412 ?        00:00:00 nginx\n"
                "  527 pts/0    00:00:00 bash\n"
            )
        if name == "ss":
            return CommandResult(
                "State  Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
                "LISTEN 0      128    0.0.0.0:22         0.0.0.0:*\n"
                "LISTEN 0      511    127.0.0.1:8080     0.0.0.0:*\n"
            )
        if name == "help":
            return CommandResult(
                "GNU bash, version 5.2.15(1)-release (x86_64-pc-linux-gnu)\n"
                "cd  echo  exit  export  false  printf  pwd  true\n"
            )
        return CommandResult(stderr=f"bash: {name}: command not found\n", status=127)
