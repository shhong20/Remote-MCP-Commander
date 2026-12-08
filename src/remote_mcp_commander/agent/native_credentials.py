"""Isolated create-only POSIX credential storage; not wired to enrollment."""
from __future__ import annotations

import os
import re
import secrets
import stat
from contextlib import contextmanager
from pathlib import Path

_TOKEN = re.compile(r"[A-Za-z0-9_-]{16,512}")


def encode_token(token: str) -> bytes:
    if not isinstance(token, str) or _TOKEN.fullmatch(token) is None:
        raise ValueError("invalid credential format")
    return (token + "\n").encode("ascii")


@contextmanager
def _private_parent(path: Path):
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise OSError("POSIX credential storage unavailable")
    if not path.is_absolute() or ".." in path.parts or path == path.parent:
        raise ValueError("absolute credential file path required")
    uid = os.getuid()
    if uid == 0 or uid != os.geteuid():
        raise PermissionError("ordinary user credential storage required")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path.anchor, flags)
    try:
        for name in path.parent.parts[1:]:
            info = os.fstat(fd)
            if info.st_uid not in {0, uid} or stat.S_IMODE(info.st_mode) & 0o022:
                raise PermissionError("unprotected credential ancestor")
            child = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError("credential parent must be owner-only mode 0700")
        yield fd, uid
    finally:
        os.close(fd)


def _check_file(info, uid, *, links=1):
    if (
        not stat.S_ISREG(info.st_mode) or info.st_uid != uid
        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != links
        or not 0 < info.st_size <= 513
    ):
        raise PermissionError("credential file metadata rejected")


def create_posix_token(path: Path, token: str) -> None:
    """Publish without overwrite in an existing trusted private parent.

    POSIX mode/owner checks are not an extended ACL audit. The operator must
    protect ancestors and exclude concurrent modifications by the same UID.
    A crash can leave an owner-only stage; no automatic replacement or retry.
    """
    payload = encode_token(token)
    with _private_parent(path) as (parent, uid):
        stage = ".remote-mcp-token-" + secrets.token_hex(16)
        fd = os.open(
            stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600, dir_fd=parent,
        )
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(os.dup(fd), "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            _check_file(os.fstat(fd), uid)
            os.link(
                stage, path.name, src_dir_fd=parent, dst_dir_fd=parent,
                follow_symlinks=False,
            )
            # The final name is published atomically and never replaces a file.
            # Failure after publication must be reconciled by the operator.
        finally:
            try:
                os.unlink(stage, dir_fd=parent)
            finally:
                os.close(fd)
        os.fsync(parent)


def read_posix_token(path: Path) -> str:
    with _private_parent(path) as (parent, uid):
        fd = os.open(
            path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=parent,
        )
        try:
            before = os.fstat(fd)
            _check_file(before, uid)
            with os.fdopen(os.dup(fd), "rb") as stream:
                data = stream.read(514)
            after = os.fstat(fd)
            _check_file(after, uid)
            if (
                len(data) != before.st_size or before.st_size != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ctime_ns != after.st_ctime_ns
            ):
                raise PermissionError("credential changed during read")
        finally:
            os.close(fd)
    try:
        token = data.decode("ascii").removesuffix("\n")
        if encode_token(token) != data:
            raise ValueError
    except (UnicodeError, ValueError):
        raise ValueError("invalid stored credential") from None
    return token


def create_private_directory(path: Path) -> None:
    """Create one new private child in an existing protected directory."""
    with _private_parent(path) as (parent, uid):
        os.mkdir(path.name, mode=0o700, dir_fd=parent)
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(path.name, flags, dir_fd=parent)
        try:
            info = os.fstat(fd)
            named = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            if (
                info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700
                or (info.st_dev, info.st_ino) != (named.st_dev, named.st_ino)
            ):
                raise PermissionError("new private directory requires local review")
            os.fsync(fd)
            os.fsync(parent)
        finally:
            os.close(fd)


def require_new_token_destination(path: Path) -> None:
    with _private_parent(path) as (parent, _):
        try:
            os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return
        raise FileExistsError("credential destination already exists")
