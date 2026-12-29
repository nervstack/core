"""Filesystem checks for a local operator with exclusive control of the selected roots."""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import IO

from nervstack.demo import SAMPLE_INFRA


class PathError(ValueError):
    """A local file or directory cannot be used safely."""


def _inspect(path: Path) -> os.stat_result | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise PathError("Cannot inspect the selected path.") from exc
    if stat.S_ISLNK(info.st_mode) or (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise PathError("Paths cannot contain links or redirects.")
    return info


def _absolute(path: Path) -> Path:
    # Never resolve through a link before checking it. Permit leading ../ for CLI siblings.
    if os.name == "posix" and path.anchor == "//":
        raise PathError("Choose an unambiguous local path.")
    parts = list(path.parts)
    base = Path.cwd()
    while parts and parts[0] == "..":
        base = base.parent
        parts.pop(0)
    if ".." in parts or any("\x00" in part for part in parts):
        raise PathError("Invalid path component.")
    if os.name == "nt" and (
        (path.drive and not path.is_absolute())
        or path.drive.startswith("\\\\")
        or any(":" in p or p.endswith((" ", ".")) for p in parts if p != path.anchor)
    ):
        raise PathError("Choose an ordinary local path.")
    return base.joinpath(*parts)


def directory(
    path: Path,
    *,
    required: bool = False,
    private: bool = False,
    output: bool = False,
    read_only: bool = False,
    strict_parents: bool = False,
) -> Path:
    """Check redirects and optionally keep checking trust below a private root."""
    path = _absolute(path)
    protected = False
    shared_parent = False
    system_owner = Path(path.anchor).stat().st_uid if os.name == "posix" else None
    for part in (*reversed(path.parents), path):
        info = _inspect(part)
        if info is None:
            # A sticky system directory protects an existing child from replacement,
            # but anyone could create a missing child before the caller opens it.
            if required or shared_parent:
                raise PathError("Choose an existing directory.")
            break
        if not stat.S_ISDIR(info.st_mode):
            raise PathError("Expected a directory.")
        if (private or output or strict_parents) and os.name == "posix":
            if part == path:
                if info.st_uid != os.geteuid() or info.st_mode & 0o002:
                    raise PathError("Use an operator-owned directory without public write access.")
                if private and info.st_mode & 0o077:
                    raise PathError("Use a private directory (0700).")
            if strict_parents or not protected:
                shared_parent = strict_parents and bool(info.st_mode & 0o022)
                if (
                    info.st_uid not in {0, os.geteuid(), system_owner}
                    or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)
                    or (shared_parent and (part == path or info.st_uid not in {0, system_owner}))
                ):
                    raise PathError("Use a trusted parent directory without shared write access.")
                protected = info.st_uid == os.geteuid() and not info.st_mode & 0o077
    if private or output:
        existing = next(parent for parent in (path, *path.parents) if _inspect(parent))
        if read_only and not output:
            if not os.access(existing, os.R_OK | os.X_OK):
                raise PathError("Choose a readable application directory.")
        elif not os.access(existing, os.W_OK | os.X_OK):
            raise PathError("Choose a writable application directory.")
    return path


def regular_file(path: Path, *, required: bool = False) -> Path:
    path = _absolute(path)
    directory(path.parent)
    info = _inspect(path)
    if info is None:
        if required:
            raise PathError("Required file is missing.")
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise PathError("Choose a regular file without links.")
    return path


def read_text(path: Path, limit: int) -> str:
    """Read bounded UTF-8 text, rechecking the opened descriptor before reading."""
    path = regular_file(path, required=True)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        with os.fdopen(os.open(path, flags), "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
                raise PathError("Unsafe or oversized input file.")
            data = stream.read(limit + 1)
            if len(data) > limit:
                raise PathError("Oversized input file.")
            return data.decode("utf-8")
    except (OSError, UnicodeError) as exc:
        raise PathError("Cannot read the selected UTF-8 file.") from exc


def separate(first: Path, second: Path) -> None:
    if first.is_relative_to(second) or second.is_relative_to(first):
        raise PathError("Choose separate workspace, storage and export locations.")


def writable(path: Path) -> Path:
    """Protect the packaged demo, Terraform files, state backups and internal directories."""
    path = _absolute(path)
    if path.is_relative_to(SAMPLE_INFRA):
        raise PathError("The packaged Terraform workspace is read-only.")
    for part in path.parts:
        name = part.lower().rstrip(" .")
        if (
            name.endswith((".tf", ".tf.json", ".tfvars", ".tfvars.json", ".tfstate", ".tfplan"))
            or ".tfstate." in name
            or name in {".terraform", "terraform.tfstate.d", ".terraform.lock.hcl"}
        ):
            raise PathError("Choose a destination outside Terraform source and state.")
    return path


def make_directory(path: Path) -> Path:
    """mkdir(parents=True) would use default permissions for intermediate directories."""
    path = directory(writable(path), output=True)
    for part in (*reversed(path.parents), path):
        if _inspect(part) is None:
            part.mkdir(mode=0o700, exist_ok=True)
    return directory(path, required=True)


@contextmanager
def atomic_file(path: Path) -> Iterator[IO[bytes]]:
    """Stage one private file on the same filesystem before publishing it."""
    path = regular_file(writable(path))
    make_directory(path.parent)
    stream = NamedTemporaryFile(dir=path.parent, delete=False)
    staged = Path(stream.name)
    try:
        with stream:
            yield stream.file
        regular_file(path)
        staged.replace(path)
    finally:
        staged.unlink(missing_ok=True)
