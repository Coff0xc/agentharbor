#!/usr/bin/env python3
"""Package tracked Go release source, never untracked workstation state."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import tarfile
from pathlib import Path, PurePosixPath

ROOT_FILES = (
    "Dockerfile", ".dockerignore", "compose.yaml", "go.mod", "go.sum", "README.md", "LICENSE",
)
REQUIRED_ROOT_FILES = set(ROOT_FILES) - {"LICENSE"}
SOURCE_DIRS = ("cmd", "internal", "third_party", "deploy", "scripts", "docs", ".github")


class PackageError(Exception):
    """A source or output does not satisfy the release inventory policy."""


def git(root: Path, *arguments: str) -> bytes:
    executable = shutil.which("git")
    if executable is None:
        raise PackageError("Git is required to determine the tracked release inventory")
    result = subprocess.run(  # noqa: S603 - resolved Git executable and fixed local inventory commands.
        [executable, "-C", str(root), *arguments],
        capture_output=True,
        check=False,
        timeout=30,
    )
    if result.returncode:
        raise PackageError("Cannot read the Git release inventory")
    return result.stdout


def sensitive_path(path: PurePosixPath) -> bool:
    for part in path.parts:
        name = part.lower()
        if (
            name in {"secrets", "certs", "node-certs", "__pycache__"}
            or name == ".env" or name.startswith(".env.")
            or name.endswith((".env", ".key", ".pem", ".p12", ".pfx", ".pyc"))
            or any(marker in name for marker in (".env.", ".key.", ".pem."))
            or any(name.endswith(suffix) for suffix in (".db", ".db-wal", ".db-shm"))
            or name.endswith((".sqlite", ".sqlite-wal", ".sqlite-shm"))
            or name.endswith((".sqlite3", ".sqlite3-wal", ".sqlite3-shm"))
        ):
            return True
    return False


def regular_source(root: Path, name: str) -> Path:
    path = root
    parts = PurePosixPath(name).parts
    for index, part in enumerate(parts):
        path = path / part
        try:
            info = path.lstat()
        except OSError as exc:
            raise PackageError(f"Tracked release source is missing: {name}") from exc
        reparse = getattr(info, "st_file_attributes", 0) & getattr(
            stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0
        )
        if stat.S_ISLNK(info.st_mode) or reparse:
            raise PackageError(f"Linked release source is not allowed: {name}")
        if index < len(parts) - 1:
            if not stat.S_ISDIR(info.st_mode):
                raise PackageError(f"Invalid release source directory: {name}")
        elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise PackageError(f"Release source must be a regular unlinked file: {name}")
    return path


def source_inventory(root: Path) -> list[tuple[str, int]]:
    top = Path(os.fsdecode(git(root, "rev-parse", "--show-toplevel")).strip()).resolve()
    if top != root:
        raise PackageError("Run packaging from the release repository root")
    entries = git(root, "ls-files", "--stage", "-z", "--", *ROOT_FILES, *SOURCE_DIRS)
    files = {}
    for entry in entries.split(b"\0"):
        if not entry:
            continue
        metadata, separator, raw_name = entry.partition(b"\t")
        if not separator:
            raise PackageError("Invalid Git release inventory")
        mode, _, stage = metadata.decode("ascii").split()
        name = os.fsdecode(raw_name)
        path = PurePosixPath(name)
        if (
            path.is_absolute() or ".." in path.parts or "\\" in name
            or path.as_posix() != name or ":" in name
            or not (name in ROOT_FILES or path.parts[0] in SOURCE_DIRS)
        ):
            raise PackageError("Invalid release source path")
        if path.is_relative_to("docs/evidence"):
            continue
        if stage != "0" or mode not in {"100644", "100755"}:
            raise PackageError(f"Unmerged or linked release source is not allowed: {name}")
        if sensitive_path(path):
            raise PackageError(f"Unexpected sensitive or generated release source: {name}")
        regular_source(root, name)
        files[name] = int(mode, 8) & 0o777
    if not REQUIRED_ROOT_FILES <= files.keys():
        raise PackageError("Required release source files are missing from Git")
    return sorted(files.items())


def package(root: Path, output: Path) -> dict:
    root = root.resolve(strict=True)
    files = source_inventory(root)
    manifest_path = output.with_suffix(output.suffix + ".json")
    if (
        output.exists() or output.is_symlink()
        or manifest_path.exists() or manifest_path.is_symlink()
    ):
        raise PackageError("Archive and manifest destinations must both be new files")
    output.parent.mkdir(parents=True, exist_ok=True)
    archive_created = manifest_created = False
    hashes = {}
    try:
        with output.open("xb") as destination:
            archive_created = True
            with tarfile.open(fileobj=destination, mode="w:gz") as archive:
                for name, mode in files:
                    source = regular_source(root, name)
                    with source.open("rb") as stream:
                        info = os.fstat(stream.fileno())
                        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                            raise PackageError(f"Release source changed while reading: {name}")
                        content = stream.read()
                        current = regular_source(root, name).stat()
                        if not os.path.samestat(info, current):
                            raise PackageError(f"Release source changed while reading: {name}")
                    member = tarfile.TarInfo(name)
                    member.size = len(content)
                    member.mode = mode
                    archive.addfile(member, io.BytesIO(content))
                    hashes[name] = hashlib.sha256(content).hexdigest()
        manifest = {
            "archive_sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
            "files": hashes,
        }
        with manifest_path.open("x", encoding="utf-8", newline="\n") as stream:
            manifest_created = True
            stream.write(json.dumps(manifest, indent=2) + "\n")
        return {
            "files": len(files), "bytes": output.stat().st_size,
            "sha256": manifest["archive_sha256"],
        }
    except Exception:
        if manifest_created:
            manifest_path.unlink(missing_ok=True)
        if archive_created:
            output.unlink(missing_ok=True)
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = package(Path(__file__).resolve().parents[1], args.output)
    except (PackageError, OSError, subprocess.TimeoutExpired) as exc:
        raise SystemExit(str(exc)) from exc
    print(json.dumps(result))


if __name__ == "__main__":
    main()
