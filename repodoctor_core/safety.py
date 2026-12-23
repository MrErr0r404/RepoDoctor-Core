"""The first check: a look at every file before any other tool reads the repository.

`inspect` runs in a separate process (child.py) with a time and memory limit, because it opens hostile files.
Archives are unpacked only in memory, piece by piece, and only the bytes that really come out are counted.
"""

from __future__ import annotations

import bz2
import gzip
import io
import json
import lzma
import posixpath
import re
import tarfile
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from . import config, files

THREAT, SUSPICIOUS, LIMIT = "threat", "suspicious", "limit"
CONTROLS = {
    "archives": "Archive bombs and unsafe archives",
    "xml": "XML bombs",
    "links": "Symbolic links",
    "programs": "Programs and disguised files",
    "install_scripts": "Install scripts",
    "code": "Suspicious code",
    "limits": "Size limits",
}
MAX_SAME = 50  # findings of one rule


@dataclass
class Log:
    hits: list[dict] = field(default_factory=list)
    checked: Counter = field(default_factory=Counter)
    gaps: dict[str, str] = field(default_factory=dict)
    count: Counter = field(default_factory=Counter)

    def hit(self, control: str, kind: str, rule: str, title: str, message: str, fix: str, path: str | None,
            strong: bool = False) -> None:
        self.count[rule] += 1
        if self.count[rule] <= MAX_SAME:
            self.hits.append({"control": control, "kind": kind, "rule": rule, "title": title, "message": message,
                              "fix": fix, "path": path, "strong": strong})
        else:
            self.gap(control, "There were more findings than RepoDoctor keeps.")

    def gap(self, control: str, reason: str) -> None:
        self.gaps.setdefault(control, reason)

    def data(self) -> dict:
        return {"hits": self.hits, "checked": dict(self.checked), "gaps": self.gaps}


@dataclass(frozen=True)
class Blob:
    path: str  # in the repository
    data: bytes
    member: str = ""  # "a.zip > b.txt" inside an archive
    depth: int = 0

    @property
    def name(self) -> str:
        return files.name_of((self.member or self.path).replace("\\", "/").rpartition(" > ")[2])


def inspect(job: dict) -> dict:
    """The work of the child process. `job` lists the neutral copies that gitrepo made."""
    log = Log()
    paths = {f["path"] for f in job["files"]}
    _links(job["files"], paths, log)
    archives = Archives(log)
    for f in job["files"]:
        _name_and_size(f, log)
        if f["at"] is None or f["mode"] == "120000":
            continue
        try:
            data = Path(f["at"]).read_bytes()
        except OSError:  # an antivirus program may have removed it
            for control in ("archives", "programs", "code"):
                log.gap(control, "A file could not be opened. An antivirus program may have blocked it.")
            continue
        _look(Blob(f["path"], data), archives, log)
    return log.data()


def _look(blob: Blob, archives: Archives, log: Log) -> None:
    _program(blob, log)
    _xml(blob, log)
    _install_script(blob, log)
    _code(blob, log)
    archives.look(blob)


# Names, sizes and links


def _name_and_size(f: dict, log: Log) -> None:
    path = f["path"]
    log.checked["limits"] += 1
    if f["size"] > config.MAX_ANY_FILE:
        log.hit("limits", LIMIT, "file-size", "Very large file",
                f"This file has {f['size'] // config.MB} MB. RepoDoctor opens files up to {config.MAX_ANY_FILE // config.MB} MB.",
                "Move large files to release downloads or Git LFS.", path)
    if path.count("/") > config.MAX_FOLDER_DEPTH:
        log.hit("limits", LIMIT, "folder-depth", "Folders are too deep",
                f"This file is inside {path.count('/')} folders.", "Move the file closer to the top.", path)
    if re.search("[\u202a-\u202e\u2066-\u2069\u200b-\u200f]", path):
        log.hit("programs", SUSPICIOUS, "hidden-name", "Hidden characters in a file name",
                "This name has invisible characters, which can make a program look like a document.",
                "Rename the file, and check what it really is.", path, strong=True)


def _links(entries: list[dict], paths: set[str], log: Log) -> None:
    for f in entries:
        if f["mode"] != "120000" or f["at"] is None:
            continue
        log.checked["links"] += 1
        try:
            target = Path(f["at"]).read_bytes()[:4096].decode("utf-8", "replace").replace("\\", "/")
        except OSError:
            log.gap("links", "A symbolic link could not be read.")
            continue
        end = posixpath.normpath(posixpath.join(posixpath.dirname(f["path"]), target))
        if target.startswith("/") or re.match(r"[A-Za-z]:", target) or end == ".." or end.startswith("../"):
            log.hit("links", SUSPICIOUS, "link-outside", "Link that leaves the repository",
                    "This symbolic link points to a place outside the repository. A tool that follows it can read or change your own files.",
                    "Replace the link with a real file, or point it to a file in the repository.", f["path"],
                    strong=re.search(r"/(etc|proc|root)(/|$)|\.(ssh|aws|gnupg)(/|$)", target) is not None)
        elif end == f["path"]:
            log.hit("links", SUSPICIOUS, "link-circle", "Link to itself", "This symbolic link never ends.",
                    "Delete the link.", f["path"])


# Programs

_HARMLESS = (".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".txt", ".md", ".json", ".csv", ".doc", ".docx", ".mp3",
             ".mp4", ".svg", ".html", ".css", ".js", ".py", ".ts", ".yml", ".yaml", ".toml", ".log")


def _program_kind(data: bytes) -> str | None:
    if data[:2] == b"MZ" and len(data) > 0x40:
        at = int.from_bytes(data[0x3C:0x40], "little")
        return "Windows" if data[at:at + 4] == b"PE\0\0" else None
    if data[:4] == b"\x7fELF":
        return "Linux"
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") or data[:4] == b"\xca\xfe\xba\xbe" and 0 < int.from_bytes(data[4:8]) < 30:
        return "macOS"  # a Java class starts the same way, but its version number is above 44
    return None


def _program(blob: Blob, log: Log) -> None:
    log.checked["programs"] += 1
    kind = _program_kind(blob.data)
    if not kind:
        return
    if blob.name.endswith(_HARMLESS):
        log.hit("programs", SUSPICIOUS, "disguised-program", "Program with the name of another kind of file",
                f"The content is a {kind} program, but the name says something else. {_inside(blob)}",
                "Do not open this file. Find out where it comes from.", blob.path, strong=True)
    else:
        log.hit("programs", SUSPICIOUS, "compiled-program", "Compiled program",
                f"This is a finished {kind} program. Nobody can see from the repository what it does. {_inside(blob)}",
                "Build programs from the source code instead, or get them from their maker.", blob.path)


def _inside(blob: Blob) -> str:
    member = "".join(c if c.isprintable() else "?" for c in blob.member[-200:])
    return f"It is inside an archive: {member}." if member else ""


# XML

_ENTITY = re.compile(rb"<!ENTITY\s+([\w.:-]+)\s+(?:(SYSTEM|PUBLIC)\s+[^>]{0,2000}|\"([^\"]*)\"|'([^']*)')\s*>")
_USED = re.compile(rb"&([\w.:-]+);")


def _xml(blob: Blob, log: Log) -> None:
    if b"<!DOCTYPE" not in blob.data[:100_000] or b"<!ENTITY" not in blob.data or files.language(blob.path) not in (None, "HTML"):
        return
    if blob.name.endswith(files.MARKDOWN):
        return
    log.checked["xml"] += 1
    texts, outside, last = {}, set(), 0
    for m in _ENTITY.finditer(blob.data):
        last = m.end()
        if m[2]:
            outside.add(m[1])
        else:
            texts.setdefault(m[1], m[3] if m[3] is not None else m[4])
    sizes: dict[bytes, int] = {}

    def size(name: bytes, around: tuple[bytes, ...]) -> int:
        """How long the text of an entity gets. It is calculated, never produced."""
        if name in around or len(around) > 200:
            raise RecursionError
        if name not in sizes:
            text = texts.get(name, b"")
            sizes[name] = len(_USED.sub(b"", text)) + sum(size(n, (*around, name)) for n in _USED.findall(text))
        return sizes[name]

    used = Counter(_USED.findall(blob.data, last))
    try:
        total = sum(n * size(name, ()) for name, n in used.items())
    except RecursionError:
        log.hit("xml", THREAT, "xml-circle", "XML bomb", "An entity in this file contains itself, so reading it never ends.",
                "Delete the file, or create it while a test runs.", blob.path)
        return
    if total > 10 * config.MB and total > config.BOMB_RATIO * len(blob.data):
        log.hit("xml", THREAT, "xml-bomb", "XML bomb", f"This small file grows to {total // config.MB:,} MB when a program reads it.",
                "Delete the file, or create it while a test runs.", blob.path)
    elif outside & used.keys():
        log.hit("xml", SUSPICIOUS, "xml-outside", "XML that loads other files",
                "This file tells the program that reads it to load another file or address.",
                "Remove the entity, or turn off external entities in the program that reads this file.", blob.path)


# Code

_FETCH_AND_RUN = re.compile(
    rb"\b(?:curl|wget|iwr|Invoke-WebRequest|irm)\b[^\n|;&]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
    rb"|\b(?:curl|wget)\b[^\n]{0,300}&&\s*(?:chmod \+x|(?:ba)?sh|node|python3?)\b"
    rb"|\b(?:iex|Invoke-Expression)\b[^\n]{0,200}(?:DownloadString|iwr|irm|Invoke-WebRequest)"
    rb"|DownloadString\([^\n]{0,300}\|\s*iex\b", re.I)
_SECRETIVE = re.compile(
    rb"\bnode\s+-e\b[^\n]{0,500}(?:https?\.|child_process|eval\()|\bpython3?\s+-c\b[^\n]{0,500}(?:urllib|requests|socket|exec\()"
    rb"|\bpowershell\b[^\n]{0,200}-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}", re.I)
_SENDS_SECRETS = re.compile(rb"\b(?:curl|wget)\b[^\n]{0,300}(?:\$\(?(?:env|printenv)\b|\.npmrc|\.ssh/|\.aws/|/etc/passwd)", re.I)
_PATTERNS = [
    ("reverse-shell", "Reverse shell", "This code gives another computer control over the one that runs it.", re.compile(
        rb"(?:ba)?sh\s+-i\s*>&\s*/dev/(?:tcp|udp)/|\bnc(?:at)?\b[^\n]{0,80}\s-e\s*/bin/(?:ba)?sh"
        rb"|socket\.socket\([^\n]{0,300}(?:\n[^\n]{0,200}){0,6}os\.dup2\([^\n]{0,60}\.fileno\(\)")),
    ("hidden-code", "Hidden code that is run", "This code unpacks a hidden text and runs it.", re.compile(
        rb"\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:__import__\(['\"]\w+['\"]\)|base64|zlib|marshal|codecs)\.\w*(?:decode|decompress|loads)"
        rb"|\beval\s*\(\s*(?:atob|base64_decode|gzinflate|str_rot13)\s*\(|\beval\s*\(\s*Buffer\.from\([^\n]{0,20000}['\"](?:base64|hex)['\"]")),
    ("download-and-run", "Code that downloads and runs a program", "This code loads text from the internet and runs it at once.", re.compile(
        rb"\b(?:exec|eval)\s*\(\s*(?:requests\.get|urllib\.request\.urlopen|urlopen)\s*\(")),
]
_NPM_HOOKS = ("preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare")


def _code(blob: Blob, log: Log) -> None:
    if files.language(blob.name) is None and not blob.data.startswith(b"#!"):
        return
    log.checked["code"] += 1
    for rule, title, message, pattern in _PATTERNS:
        if pattern.search(blob.data):
            log.hit("code", SUSPICIOUS, rule, title, f"{message} {_inside(blob)}",
                    "Do not run this project before you know what this file is for. Security tools and tests can contain such code on purpose.",
                    blob.path, strong=True)


def _install_script(blob: Blob, log: Log) -> None:
    """Code that runs by itself when somebody installs the project."""
    if blob.name in ("package.json", "composer.json"):
        try:
            scripts = json.loads(blob.data).get("scripts", {})
            texts = [str(v).encode() for k, v in scripts.items() if k in _NPM_HOOKS or k.startswith(("pre-", "post-"))]
        except (ValueError, AttributeError, RecursionError):
            log.gap("install_scripts", f"A {blob.name} file could not be read.")
            return
    elif blob.name == "setup.py":
        texts = [blob.data]
    else:
        return
    log.checked["install_scripts"] += 1
    for text in texts:
        for pattern, what in ((_FETCH_AND_RUN, "downloads a program and runs it"), (_SECRETIVE, "runs hidden code"),
                              (_SENDS_SECRETS, "sends private files or settings to another computer")):
            if pattern.search(text):
                log.hit("install_scripts", SUSPICIOUS, "install-script", "Suspicious install script",
                        f"Installing this project {what}. {_inside(blob)}",
                        "Do not install the project before you have read this script.", blob.path, strong=True)
                return


# Archives

_CLOSED = {b"7z\xbc\xaf\x27\x1c": "7z", b"Rar!\x1a\x07": "RAR", b"\x28\xb5\x2f\xfd": "Zstandard", b"MSCF\0\0\0\0": "CAB"}
_OPENERS = {b"\x1f\x8b\x08": lambda f: gzip.GzipFile(fileobj=f), b"BZh": bz2.BZ2File, b"\xfd7zXZ\0": lzma.LZMAFile}
_BROKEN = (zipfile.BadZipFile, tarfile.TarError, zlib.error, lzma.LZMAError, EOFError, OSError, ValueError,
           NotImplementedError, RuntimeError, KeyError, IndexError)


class _TooMuch(Exception):
    pass


class _Metered(io.RawIOBase):
    """Counts what comes out of a compressed file, and stops at the limit."""

    def __init__(self, source, archives: Archives):
        self.source, self.archives = source, archives

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        data = self.source.read(min(len(buffer), 1 << 16))
        buffer[:len(data)] = data
        self.archives.spend(len(data))
        return len(data)


class Archives:
    def __init__(self, log: Log):
        self.log = log
        self.unpacked = 0  # of all archives of the repository
        self.entries = 0
        self.outer: list[tuple[Blob, int]] = []  # the archives that are open, and `unpacked` when each was opened

    def spend(self, size: int) -> None:
        self.unpacked += size
        if self.unpacked > config.MAX_UNPACKED:
            raise _TooMuch

    def look(self, blob: Blob) -> None:
        data = blob.data
        for magic, name in _CLOSED.items():
            if data.startswith(magic):
                self.log.gap("archives", f"RepoDoctor cannot open {name} archives.")
                return
        opener = next((o for magic, o in _OPENERS.items() if data.startswith(magic)), None)
        is_zip = data.startswith((b"PK\3\4", b"PK\5\6")) or data[-65_557:].rfind(b"PK\5\6") >= 0 and zipfile.is_zipfile(io.BytesIO(data))
        is_tar = data[257:262] == b"ustar"
        if not (opener or is_zip or is_tar):
            return
        if any(outer.data == data for outer, _ in self.outer):
            self.log.hit("archives", THREAT, "archive-circle", "Archive that contains itself",
                         "Unpacking this archive with everything inside never ends.", "Delete the archive.", blob.path)
            return
        if blob.depth > config.MAX_ARCHIVE_DEPTH:
            self.log.hit("archives", LIMIT, "archive-depth", "Archives nested too deeply",
                         f"RepoDoctor opens up to {config.MAX_ARCHIVE_DEPTH} archives in each other.",
                         "Store the inner files directly.", blob.path)
            return
        if self.unpacked > config.MAX_UNPACKED:
            self.log.gap("archives", "Earlier archives already used up the unpacking limit.")
            return
        self.outer.append((blob, self.unpacked))
        try:
            if is_zip:
                self._zip(blob)
            elif is_tar:
                self._tar(blob, io.BytesIO(data))
            else:
                self._stream(blob, opener(io.BytesIO(data)))
            self.log.checked["archives"] += 1
        except _TooMuch:
            if len(self.outer) > 1:
                raise  # the outermost archive reports it once
            self._over()
        except _BROKEN:
            self.log.gap("archives", "An archive is damaged or unusual, and could not be read to its end.")
        finally:
            self.outer.pop()

    def _over(self) -> None:
        blob, before = self.outer[0]
        out, limit = self.unpacked - before, config.MAX_UNPACKED // config.MB
        ratio = out // max(1, len(blob.data))
        if ratio >= config.BOMB_RATIO:
            self.log.hit("archives", THREAT, "archive-bomb", "Archive bomb",
                         f"This archive had already become {ratio:,} times larger when RepoDoctor stopped at {limit} MB.",
                         "Delete the archive and do not unpack it.", blob.path)
        else:
            self.log.hit("archives", LIMIT, "archive-size", "Archives too large to unpack",
                         f"The archives of this repository unpack to more than {limit} MB. That says nothing about their purpose.",
                         "Move large archives to release downloads.", blob.path)
        self.log.gap("archives", "Not every archive was read to its end.")

    def _stream(self, blob: Blob, source) -> None:
        inside = io.BufferedReader(_Metered(source, self), 1 << 16)
        if inside.peek(512)[257:262] == b"ustar":
            self._tar(blob, inside)
        else:
            self._member(blob, blob.name.rpartition(".")[0] or "content", inside)

    def _zip(self, blob: Blob) -> None:
        with zipfile.ZipFile(io.BytesIO(blob.data)) as archive:
            for info in archive.infolist():
                self._entry(blob, info.filename)
                if info.flag_bits & 1:
                    self.log.gap("archives", "An archive has encrypted files, which cannot be read without the password.")
                elif not info.is_dir():
                    with archive.open(info) as source:
                        self._member(blob, info.filename, io.BufferedReader(_Metered(source, self), 1 << 16))

    def _tar(self, blob: Blob, source) -> None:
        with tarfile.open(fileobj=source, mode="r|") as archive:
            for info in archive:
                self._entry(blob, info.name)
                if info.issparse():
                    if info.size > config.MAX_UNPACKED:
                        self.log.hit("archives", SUSPICIOUS, "sparse-file", "Almost empty file of a huge size",
                                     f"A file in this archive claims {info.size // config.MB:,} MB, but holds almost nothing.",
                                     "Do not unpack the archive before you know what it is for.", blob.path)
                elif info.issym() or info.islnk():
                    end = posixpath.normpath(posixpath.join(posixpath.dirname(info.name) if info.issym() else "", info.linkname))
                    if info.linkname.startswith("/") or end.startswith(".."):
                        self._unsafe(blob, "holds a link to a place outside its own folder")
                elif info.isfile():
                    self._member(blob, info.name, archive.extractfile(info))

    def _entry(self, blob: Blob, name: str) -> None:
        self.entries += 1
        if self.entries > config.MAX_ARCHIVE_ENTRIES:
            self.log.gap("archives", f"The archives hold more than {config.MAX_ARCHIVE_ENTRIES:,} files.")
            raise EOFError
        plain = name.replace("\\", "/")
        if plain.startswith("/") or re.match(r"[A-Za-z]:", plain) or ".." in plain.split("/"):
            self._unsafe(blob, "would write a file outside the folder it is unpacked into")

    def _unsafe(self, blob: Blob, what: str) -> None:
        self.log.hit("archives", SUSPICIOUS, "archive-path", "Unsafe path in an archive", f"This archive {what}.",
                     "Do not unpack it with a simple tool. Create the archive again without such paths.", blob.path, strong=True)

    def _member(self, blob: Blob, name: str, source) -> None:
        """Measure a member to its end, and look into it if it is not too large."""
        kept = bytearray()
        while chunk := source.read(1 << 16):
            if len(kept) <= config.MAX_MEMBER:
                kept += chunk
        if len(kept) > config.MAX_MEMBER:
            self.log.gap("archives", "A file in an archive was measured, but is too large to look into.")
            return
        member = f"{blob.member} > {name}" if blob.member else name
        _look(Blob(blob.path, bytes(kept), member, blob.depth + 1), self, self.log)
