"""Line-oriented parser for pip-style requirements files.

Physical lines that end in a backslash are joined first, with pip's rules; a
joined line is located at its first physical line. Merge conflict markers are
recognized before that, on the physical lines.

Grammar handled per logical line:
  requirement    := name_with_extras [version_spec | '(' version_spec ')'] [';' marker] options
  url_form       := name_with_extras '@' url [' ;' marker] options
  vcs_line       := ('git+'|'hg+'|'svn+'|'bzr+') url [ '#egg=' name ] options
  direct_line    := (archive_url | archive_path | folder_path) [';' marker] options
  options        := [ ' --hash=' algo ':' hex | ' --config-settings=' value ]*
  editable_line  := '-e '|'--editable ' vcs_line | local_path
  option_line    := '--' word [ '=' value | ' ' value ]
                  | '-' short [ value | ' ' value ]
"""

from __future__ import annotations

import codecs
import re
import shlex
from typing import Iterable, Iterator, List, Optional, Tuple
from urllib.parse import unquote

from .model import Line, Location, ParsedFile

# PEP 508 says names must be ASCII. We deliberately accept Unicode word chars
# in the parser so that homograph-attack names ARE captured; rule A007 then
# flags them. ``\w`` in Python 3 already matches Unicode letters and digits.
NAME_RE = re.compile(r"^\w[\w.-]*")
EXTRAS_RE = re.compile(r"^\[([A-Za-z0-9._,\s-]*)\]")
VERSION_OP_RE = re.compile(r"^(===|==|!=|<=|>=|~=|<|>)")
VERSION_VAL_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._+*!-]*)")
HASH_RE = re.compile(r"^[A-Za-z0-9_]+:[A-Fa-f0-9]+$")
BOM = "\ufeff"

VCS_SCHEMES = ("git+", "hg+", "svn+", "bzr+")
REMOTE_SCHEMES = ("http:", "https:", "ftp:")
URL_SCHEMES = REMOTE_SCHEMES + ("file:",)

# The archive extensions that pip installs from.
ARCHIVE_EXTENSIONS = (
    ".whl", ".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz",
    ".tar.xz", ".txz", ".tlz", ".tar.lz", ".tar.lzma",
)

# The options that pip accepts in a requirements file.
FLAG_OPTIONS = frozenset((
    "--no-index", "--prefer-binary", "--require-hashes",
    "--no-require-hashes", "--pre",
))
VALUE_OPTIONS = frozenset((
    "-i", "--index-url", "--pypi-url", "--extra-index-url",
    "-c", "--constraint", "-r", "--requirement", "-e", "--editable",
    "-f", "--find-links", "--no-binary", "--only-binary", "--all-releases",
    "--only-final", "--trusted-host", "--use-feature",
    "--hash", "-C", "--config-settings",
))
# The ones among them that belong to a single requirement.
REQUIREMENT_OPTIONS = frozenset(("--hash", "-C", "--config-settings"))

_COMMENT_LINE = re.compile(r"(^|\s+)#.*$")
_CONFLICT_MARKER = re.compile(r"^(?:(?:<{7}|>{7}|\|{7})(?: |$)|={7}$)")
_ENV_START = re.compile(r"^\$\{[A-Z0-9_]+\}")
_NAMED_URL = re.compile(r"^(\w[\w.-]*)\s*(?:(\[[^\]]*\])\s*)?@\s*(.*)$")
_URL_MARKER = re.compile(r"\s;|;\s")
_URL_HASH = re.compile(r"[#&](sha256|sha384|sha512)=([A-Fa-f0-9]+)(?=&|$)")


def decode_bytes(data: bytes) -> str:
    """Decode a requirements file: UTF-8, or what its byte-order mark says."""
    # UTF-32 comes first: its little-endian mark starts with the UTF-16 one.
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return data.decode("utf-32")
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16")
    return data.decode("utf-8-sig")


def _logical_lines(numbered: Iterable[Tuple[int, str]]) -> Iterator[Tuple[int, str]]:
    """Join continued lines: (number of the first physical line, joined text)."""
    buf: List[str] = []
    start = 0
    for number, line in numbered:
        comment = _COMMENT_LINE.match(line)
        if line.endswith("\\") and not comment:
            if not buf:
                start = number
            buf.append(line.strip("\\"))
            continue
        if comment:  # a comment line ends the continuation
            line = " " + line
        if buf:
            yield start, "".join(buf) + line
            buf = []
        else:
            yield number, line
    if buf:
        yield start, "".join(buf)


def _canonicalize(name: str) -> str:
    """PEP 503 canonicalization: lowercase, runs of . _ - collapsed to single -."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _strip_inline_comment(text: str) -> str:
    """Strip a trailing ``# ...`` comment.

    A ``#`` is only treated as a comment start when preceded by whitespace or
    at start of line, and is never inside quotes (requirement lines never use
    quotes, so simple whitespace check suffices).
    """
    # Find " #" (space-then-hash) or "\t#" or ^#
    if not text:
        return text
    if text[0] == "#":
        return ""
    m = re.search(r"\s#", text)
    if m:
        return text[: m.start()]
    return text


def _parse_options(
    text: str,
) -> Tuple[List[Tuple[str, Optional[str]]], List[str], Optional[str]]:
    """Read pip options: ([(option, value)], other words, error)."""
    lexer = shlex.shlex(text, posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    lexer.escape = ""  # keep the backslashes of a Windows path
    options: List[Tuple[str, Optional[str]]] = []
    words: List[str] = []
    try:
        tokens = iter(list(lexer))
    except ValueError:
        return options, words, "unbalanced quotes"
    for token in tokens:
        if not token.startswith("-"):
            words.append(token)
            continue
        value: Optional[str]
        if token.startswith("--"):
            opt, attached, value = token.partition("=")
        else:
            opt, attached, value = token[:2], token[2:], token[2:]
        if opt in FLAG_OPTIONS and not attached:
            options.append((opt, None))
        elif opt in VALUE_OPTIONS:
            if not attached:
                value = next(tokens, None)
                if value is None:
                    return options, words, f"option {opt} needs a value"
            options.append((opt, value))
        else:
            return options, words, "not an option that pip accepts here"
    return options, words, None


def _split_options(
    text: str,
) -> Tuple[str, List[str], Optional[str], Optional[str]]:
    """Split the options off a requirement: (requirement, hashes, error, ignored).

    ``error`` is set where pip rejects the line, ``ignored`` where pip installs
    the requirement but disregards something that follows it.
    """
    m = re.search(r"\s-", text)
    if not m:
        return text.strip(), [], None, None
    body = text[: m.start()].strip()
    options, words, error = _parse_options(text[m.start() :])
    hashes = []
    ignored = "pip ignores the text after the options" if words else None
    for opt, value in options:
        if opt == "--hash" and HASH_RE.match(value or ""):
            hashes.append(value or "")
        elif opt == "--hash":
            error = error or "--hash value is not of the form algorithm:hex"
        elif opt not in REQUIREMENT_OPTIONS:
            ignored = f"pip ignores the option {opt} after a requirement"
    return body, hashes, error, ignored


def _split_markers(text: str) -> Tuple[str, Optional[str]]:
    """Split off PEP 508 environment markers on the first `` ;`` boundary."""
    idx = text.find(";")
    if idx < 0:
        return text.strip(), None
    return text[:idx].strip(), text[idx + 1 :].strip()


def _parse_extras(text: str) -> Tuple[List[str], str]:
    m = EXTRAS_RE.match(text)
    if not m:
        return [], text
    body = m.group(1)
    rest = text[m.end() :]
    extras = [x.strip() for x in body.split(",") if x.strip()]
    return extras, rest


def _parse_version_specs(text: str) -> Tuple[List[str], str]:
    specs: List[str] = []
    remaining = text
    while remaining:
        op_m = VERSION_OP_RE.match(remaining)
        if not op_m:
            break
        op = op_m.group(1)
        rest = remaining[op_m.end() :].lstrip()
        val_m = VERSION_VAL_RE.match(rest)
        if not val_m:
            # broken version spec; give up cleanly
            return specs, remaining
        val = val_m.group(1)
        specs.append(op + val)
        remaining = rest[val_m.end() :].lstrip()
        if remaining.startswith(","):
            remaining = remaining[1:].lstrip()
            continue
        break
    return specs, remaining


def _detect_vcs(url: str) -> Optional[str]:
    for scheme in VCS_SCHEMES:
        if url.lower().startswith(scheme):
            return scheme[:-1]
    return None


def _extract_vcs_ref(url: str) -> Optional[str]:
    """Return the ref between the last ``@`` and the following ``#``/end.

    Only the ``@`` that comes AFTER the URL path is considered; user-info ``@``
    in ``git+ssh://user@host/repo`` is skipped because that ``@`` appears
    before the path's last ``/``. Ref must be after the last ``/`` of the
    truncated URL (i.e. embedded in or immediately after the final path
    segment), matching pip's ``vcsurl@ref#egg=name`` convention.
    """
    hash_idx = url.find("#")
    tail = url[:hash_idx] if hash_idx >= 0 else url
    last_slash = tail.rfind("/")
    at_idx = tail.rfind("@")
    if at_idx < 0:
        return None
    if last_slash >= 0 and at_idx < last_slash:
        return None
    ref = tail[at_idx + 1 :]
    return ref or None


def _egg_name(url: str) -> Optional[str]:
    m = re.search(r"[#&]egg=([A-Za-z0-9][A-Za-z0-9._-]*)", url)
    return m.group(1) if m else None


def _split_url_markers(text: str) -> Tuple[str, Optional[str]]:
    """Like _split_markers, for a URL, which may itself contain a ``;``."""
    m = _URL_MARKER.search(text)
    if not m:
        return text.strip(), None
    return text[: m.start()].strip(), text[m.end() :].strip()


def _url_hashes(url: str) -> List[str]:
    """The strong hashes in a URL fragment, which pip verifies like --hash."""
    _, sep, fragment = url.partition("#")
    return [f"{alg}:{val}" for alg, val in _URL_HASH.findall(sep + fragment)]


def _strip_extras(target: str) -> str:
    if target.endswith("]") and "[" in target:
        return target[: target.rindex("[")].rstrip()
    return target


def _file_name(target: str) -> str:
    """Last component of a URL or path, without fragment, query and extras."""
    target = target.split("#", 1)[0]
    if target.lower().startswith(URL_SCHEMES):
        target = unquote(target.split("?", 1)[0])
    return re.split(r"[/\\]", _strip_extras(target))[-1]


def _direct_type(target: str) -> str:
    """'archive' or 'folder'. A download is always an archive."""
    if target.lower().startswith(REMOTE_SCHEMES):
        return "archive"
    if _file_name(target).lower().endswith(ARCHIVE_EXTENSIONS):
        return "archive"
    return "folder"


def _archive_name(target: str) -> Optional[str]:
    """Package name in a wheel or source archive file name, if it has one."""
    filename = _file_name(target)
    for ext in sorted(ARCHIVE_EXTENSIONS, key=len, reverse=True):
        if filename.lower().endswith(ext):
            stem = filename[: -len(ext)]
            break
    else:
        return None
    if ext == ".whl":
        name = stem.split("-", 1)[0]
    else:
        name, _, version = stem.rpartition("-")
        if not re.match(r"v?[0-9]", version):
            return None
    m = NAME_RE.match(name)
    return name if m and m.end() == len(name) else None


def _is_path(body: str) -> bool:
    """True if pip reads this text as the path of an archive or a folder."""
    if body.startswith("."):
        return True
    op = re.search(r"[=!<>~]=|[<>]", body)
    before_op = body[: op.start()] if op else body
    if "/" in before_op or "\\" in before_op:
        return True
    return _strip_extras(body).lower().endswith(ARCHIVE_EXTENSIONS)


def _parse_requirement_body(body: str, loc: Location, raw: str) -> Line:
    """Parse a non-option requirement line body (comment/blank already handled)."""
    body, hashes, error, ignored = _split_options(body)
    if error:
        return Line(kind="invalid", raw=raw, location=loc, error=error)
    line = _parse_requirement(body, hashes, loc, raw)
    line.error = line.error or ignored
    return line


def _parse_requirement(body: str, hashes: List[str], loc: Location, raw: str) -> Line:
    """Parse a requirement whose options have been split off."""
    def invalid(error: str) -> Line:
        return Line(kind="invalid", raw=raw, location=loc, error=error)

    if _ENV_START.match(body):
        return invalid("its content comes from an environment variable")

    # A URL on its own: a repository or an archive.
    vcs = _detect_vcs(body)
    if vcs:
        url, markers = _split_url_markers(body)
        egg = _egg_name(url)
        return Line(
            kind="requirement",
            raw=raw,
            location=loc,
            name=_canonicalize(egg) if egg else None,
            raw_name=egg,
            url=url,
            vcs=vcs,
            vcs_ref=_extract_vcs_ref(url),
            markers=markers,
            hashes=hashes,
        )
    if body.lower().startswith(URL_SCHEMES):
        url, markers = _split_url_markers(body)
        return _direct_line(url, markers, hashes, loc, raw)

    # URL-form: 'name @ url'; the spaces are optional.
    named = _NAMED_URL.match(body)
    if named:
        raw_name = named.group(1)
        extras, _ = _parse_extras(named.group(2) or "")
        url, markers = _split_url_markers(named.group(3))
        vcs = _detect_vcs(url)
        from_env = _ENV_START.match(url)
        known = vcs or url.lower().startswith(URL_SCHEMES)
        if not url or re.search(r"\s", url) or ("://" in url and not (known or from_env)):
            return invalid("not a URL that pip accepts")
        return Line(
            kind="requirement",
            raw=raw,
            location=loc,
            name=_canonicalize(raw_name),
            raw_name=raw_name,
            extras=extras,
            url=url,
            vcs=vcs,
            vcs_ref=_extract_vcs_ref(url) if vcs else None,
            direct_type=None if vcs or from_env else _direct_type(url),
            markers=markers,
            hashes=hashes if vcs else hashes + _url_hashes(url),
            error="its URL comes from an environment variable" if from_env else None,
        )
    if "://" in body.split(";", 1)[0]:
        return invalid("URL-form requirement missing valid name")

    body, markers = _split_markers(body)
    if _is_path(body):
        return _direct_line(body, markers, hashes, loc, raw)

    # Plain PEP 508: name[extras]version_spec
    n_m = NAME_RE.match(body)
    if not n_m:
        return invalid("unrecognized requirement syntax")
    raw_name = n_m.group(0)
    extras, rest = _parse_extras(body[n_m.end() :].lstrip())
    rest = rest.lstrip()
    if rest.startswith("(") and rest.endswith(")"):
        rest = rest[1:-1].strip()
    specs, rest_after = _parse_version_specs(rest)
    if rest_after.strip():
        return invalid("unexpected text after the name or version")
    return Line(
        kind="requirement",
        raw=raw,
        location=loc,
        name=_canonicalize(raw_name),
        raw_name=raw_name,
        extras=extras,
        version_specs=specs,
        markers=markers,
        hashes=hashes,
    )


def _direct_line(
    url: str, markers: Optional[str], hashes: List[str], loc: Location, raw: str
) -> Line:
    """An archive or folder that is given by URL or path alone."""
    name = _egg_name(url) or _archive_name(url)
    return Line(
        kind="direct",
        raw=raw,
        location=loc,
        name=_canonicalize(name) if name else None,
        raw_name=name,
        url=url,
        direct_type=_direct_type(url),
        markers=markers,
        hashes=hashes + _url_hashes(url),
    )


def _parse_option_line(text: str, loc: Location, raw: str) -> List[Line]:
    """Parse a line starting with '-' or '--': one Line per pip option."""
    options, words, error = _parse_options(text)
    lines: List[Line] = []
    for opt, value in options:
        if opt in REQUIREMENT_OPTIONS:
            # Per-requirement options; on -e lines pip reads --config-settings.
            if opt == "--hash" or not (lines and lines[0].kind == "editable"):
                error = error or f"option {opt} has no effect without a requirement"
            continue
        if opt == "--pypi-url":  # pip's other name for the same option
            opt = "--index-url"
        line = Line(
            kind="option", raw=raw, location=loc, option=opt, option_value=value or None
        )
        if opt in ("-e", "--editable"):
            line = _editable_line(value or "", loc, raw)
            if words and words[0].startswith(";"):
                line.markers = " ".join(words)[1:].strip()
                words = []
        elif opt in ("-r", "--requirement", "-c", "--constraint"):
            line.kind = "include"
            line.option_value = value
            if opt in ("-r", "--requirement"):
                if (value or "").lower().startswith(URL_SCHEMES):
                    line.error = "a file given by URL is not read"
                elif "${" in (value or ""):
                    line.error = "its path comes from an environment variable"
        lines.append(line)
    if words and not error:
        error = "pip ignores the text after the option"
    if error:
        lines.append(Line(kind="invalid", raw=raw, location=loc, error=error))
    return lines


def _editable_line(val: str, loc: Location, raw: str) -> Line:
    vcs = _detect_vcs(val)
    egg = _egg_name(val)
    return Line(
        kind="editable",
        raw=raw,
        location=loc,
        editable=True,
        url=val or None,
        vcs=vcs,
        vcs_ref=_extract_vcs_ref(val) if vcs else None,
        raw_name=egg,
        name=_canonicalize(egg) if egg else None,
    )


def parse_text(text: str, path: str = "<string>") -> ParsedFile:
    """Parse the full text of a requirements file into a ParsedFile.

    ``text`` is the raw file contents. A leading BOM is stripped. Both LF and
    CRLF line endings are accepted; ``\\r`` bytes are stripped before parsing.
    """
    if text.startswith(BOM):
        text = text[len(BOM) :]

    pf = ParsedFile(path=path)
    physical = []
    for i, raw in enumerate(text.splitlines(), start=1):
        if _CONFLICT_MARKER.match(raw):
            loc = Location(line=i, col=1)
            pf.lines.append(Line(kind="conflict", raw=raw, location=loc))
        else:
            physical.append((i, raw))
    for i, raw in _logical_lines(physical):
        loc = Location(line=i, col=1)
        # Strip a lone \r (shouldn't happen after splitlines, defensive)
        line_text = raw.rstrip("\r")
        stripped = line_text.strip()
        if not stripped:
            pf.lines.append(Line(kind="blank", raw=raw, location=loc))
            continue
        if stripped.startswith("#"):
            pf.lines.append(Line(kind="comment", raw=raw, location=loc))
            continue
        # Strip inline comment before further parsing
        no_comment = _strip_inline_comment(line_text)
        no_comment = no_comment.strip()
        if no_comment.startswith("-"):
            lines = _parse_option_line(no_comment, loc, raw)
        else:
            lines = [_parse_requirement_body(no_comment, loc, raw)]
        for line in lines:
            # Only --hash switches pip to hash-checking mode for the whole
            # file; a hash in a URL fragment covers its own line.
            if line.hashes and line.hashes != _url_hashes(line.url or ""):
                pf.any_hash_line = True
            if line.kind == "option" and line.option == "--require-hashes":
                pf.require_hashes = True
        pf.lines.extend(lines)
    pf.lines.sort(key=lambda line: line.location.line)
    return pf
