"""The scope: which files are read, which are left out, and which could not be read."""

from __future__ import annotations

import fnmatch
import os
import stat
from typing import Iterable, List, NamedTuple, Sequence, Set, Tuple, Union

from . import filetypes as F

MAX_BYTES = 20 * 1024 * 1024
CONTAINERS = (
    (b"PK\x03\x04", "zip container"), (b"PK\x05\x06", "zip container"), (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"), (b"\xfd7zXZ\x00", "xz"), (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"), (b"\x28\xb5\x2f\xfd", "zstd"), (b"\x5d\x00\x00", "lzma"), (b"LZIP", "lzip"),
    (b"\x04\x22\x4d\x18", "lz4"), (b"\x1f\x9d", "compress"), (b"MSCF", "cabinet"),
)
ZIP_END = b"PK\x05\x06"                 # in the last 64 KB of a zip container, whatever stands before it


class ScopeProblem(Exception):
    """A path that was asked for cannot be used."""


class Entry(NamedTuple):
    rel: str       # as reported, always with /
    full: str      # as opened
    place: str     # below what was asked for: folders above it say nothing about the file


class Note(NamedTuple):
    path: str
    why: str


class Text(NamedTuple):
    text: str
    clean: bool    # False: not valid UTF-8, read byte for byte
    link: bool     # the text is the target of a link


class Binary(NamedTuple):
    data: bytes


class Scope:
    def __init__(self, skips: Sequence[str] = (), own: Iterable[str] = ()):
        self.files: List[Entry] = []
        self.left_out: List[Note] = []        # by rule or on request
        self.unread: List[Note] = []          # in scope, but not read
        self.skips = [s.replace("\\", "/").rstrip("/") for s in skips]
        self.unused_skips: Set[str] = set(self.skips)
        self._own = {_key(p) for p in own}
        self._seen: Set[str] = set()

    def skipped(self, rel: str, top: str = "") -> bool:
        """Does a --skip name this path, or a folder above it?  top, a folder that was asked for, stays."""
        parts = rel.split("/")
        for k in range(top.count("/") + 1, len(parts) + 1):
            for p in self.skips:
                if fnmatch.fnmatchcase("/".join(parts[:k]), p) or fnmatch.fnmatchcase(parts[k - 1], p):
                    self.unused_skips.discard(p)
                    self.left_out.append(Note(rel, "left out by --skip " + p))
                    return True
        return False

    def add(self, rel: str, full: str, place: str, top: str = "") -> None:
        key = _key(full)
        if key in self._seen:
            return
        self._seen.add(key)
        if key in self._own:
            self.left_out.append(Note(rel, "the record itself"))
        elif not self.skipped(rel, top):
            self.files.append(Entry(rel, full, place))


def _reason(e: Exception) -> str:
    return getattr(e, "strerror", None) or str(e)


def _key(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _posix(path: str) -> str:
    return path.replace(os.sep, "/")


def _is_link(path: str) -> bool:
    """A symbolic link, or a Windows junction, which os.path knows only from Python 3.12 on."""
    try:
        st = os.lstat(path)
    except (OSError, ValueError):
        return False
    return stat.S_ISLNK(st.st_mode) or (getattr(st, "st_reparse_tag", 0) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1))


def _shared(folders: Iterable[str]) -> str:
    """The folder that holds all of these, or "" when they are on different drives."""
    try:
        return os.path.commonpath([os.path.abspath(f) for f in folders])
    except ValueError:
        return ""


def _place(path: str, name: str, shared: str) -> str:
    """A file that was named by itself, seen from the folder that holds everything that was named."""
    below = _posix(os.path.relpath(path, shared)) if shared else _posix(os.path.basename(path))
    return "/".join(below.split("/")[-len(name.split("/")):])


def from_paths(paths: Sequence[str], skips: Sequence[str], own: Iterable[str] = ()) -> Scope:
    scope = Scope(skips, own)
    kinds = []
    for root in paths:
        try:
            kinds.append((root, stat.S_ISDIR(os.stat(root).st_mode)))
        except (OSError, ValueError) as e:
            raise ScopeProblem("cannot read " + root + ": " + _reason(e))
    shared = _shared(root if is_dir else os.path.dirname(os.path.abspath(root)) for root, is_dir in kinds)
    for root, is_dir in kinds:
        name = _posix(os.path.normpath(root))
        if is_dir:
            # One of several folders keeps its own name, so that "src tests" still knows its tests.
            last = "" if _key(root) == _key(shared) else os.path.basename(os.path.abspath(root)) + "/"
            _walk(root, "" if len(paths) == 1 or name == "." else name + "/", last, scope)
        else:
            # A link that is asked for by name is followed; inside a tree only its target is read.
            scope.add(name, os.path.realpath(root) if _is_link(root) else root, _place(root, name, shared))
    scope.files.sort()
    return scope


def from_list(items: Sequence[str], skips: Sequence[str], own: Iterable[str] = ()) -> Scope:
    scope = Scope(skips, own)
    shared = _shared(os.path.dirname(os.path.abspath(item)) for item in items)
    for item in items:
        name = _posix(os.path.normpath(item))
        is_file = os.path.lexists(item) and (_is_link(item) or not os.path.isdir(item))
        if is_file:
            scope.add(name, item, _place(item, name, shared))
        elif not scope.skipped(name):
            scope.unread.append(Note(name, "listed, but " + ("a folder" if os.path.isdir(item) else "not there")))
    scope.files.sort()
    return scope


def _walk(top: str, prefix: str, last: str, scope: Scope) -> None:
    """prefix: what the report puts before each path; last: the name of the folder, where it matters."""
    stack: List[Tuple[str, str]] = [(top, prefix)]
    while stack:
        folder, pre = stack.pop()
        try:
            entries = sorted(os.scandir(folder), key=lambda e: e.name)
        except OSError as e:
            scope.unread.append(Note(pre.rstrip("/") or ".", "folder cannot be listed: " + _reason(e)))
            continue
        for e in entries:
            rel = pre + e.name
            if e.name in F.VCS_DIRS:
                scope.left_out.append(Note(rel, "version control data"))
            elif _is_link(e.path) or not e.is_dir(follow_symlinks=False):
                scope.add(rel, e.path, last + rel[len(prefix):], prefix)
            elif e.name in F.INSTALLED_DIRS:
                scope.left_out.append(Note(rel, "installed packages or a cache"))
            elif os.path.isfile(os.path.join(e.path, "pyvenv.cfg")):
                scope.left_out.append(Note(rel, "a virtual environment"))
            elif not scope.skipped(rel, prefix):
                stack.append((e.path, rel + "/"))


def read(entry: Entry) -> Union[Text, Binary, str]:
    """The content, or a str that says why the file was not read."""
    try:
        if _is_link(entry.full):
            return Text(_posix(os.readlink(entry.full)), True, True)
        st = os.lstat(entry.full)
        if not stat.S_ISREG(st.st_mode):
            return "not a regular file"
        if st.st_size > MAX_BYTES:
            return "larger than " + str(MAX_BYTES // (1024 * 1024)) + " MB"
        with open(entry.full, "rb") as fh:
            got = decode(fh.read())
        if isinstance(got, Binary) and F.file_type(entry.place, "") != F.UNKNOWN \
                and not got.data.startswith(b"bplist"):          # a property list may be binary
            return "NUL bytes in a text file: damaged, or UTF-16 without a byte-order mark"
        return got
    except OSError as e:
        return _reason(e)


def decode(data: bytes) -> Union[Text, Binary, str]:
    clean = True
    try:
        if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
            text = data.decode("utf-32")
        elif data.startswith((b"\xff\xfe", b"\xfe\xff")):
            text = data.decode("utf-16")
        else:
            for magic, what in CONTAINERS:
                if data.startswith(magic):
                    return what + ", not looked inside"
            if ZIP_END in data[-66000:]:
                return "zip container, not looked inside"
            if b"\x00" in data:
                return Binary(data)
            text = data.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        if e.encoding.startswith("utf-16") or e.encoding.startswith("utf-32"):
            return "damaged " + e.encoding + " text"
        text, clean = data.decode("latin-1"), False
    return Text(text.replace("\r\n", "\n").replace("\r", "\n"), clean, False)


def times_in_binary(data: bytes, form: str) -> int:
    """How often the letters of a name stand in a file that is not text.

    Such a file may store its fields without anything between them, so what touches the letters
    counts only for a name so short that it would turn up by chance.
    """
    def count(encoding: str, width: int) -> int:
        needle, n = form.encode(encoding), 0
        i = data.find(needle)
        while i >= 0:
            j = i + len(needle)
            beside = data[max(0, i - width):i].strip(b"\x00") + data[j:j + width].strip(b"\x00")
            n += len(form) > 3 or not any(c < 128 and (chr(c).isalnum() or c == 95) for c in beside)
            i = data.find(needle, j)
        return n
    return sum(max(count(name + "-le", width), count(name + "-be", width)) for name, width in (("utf-16", 2), ("utf-32", 4))) + count("ascii", 1)
