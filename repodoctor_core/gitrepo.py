"""Downloads one commit without ever checking it out.

Git only works on a bare repository. RepoDoctor lists the tree and copies the files itself, so hooks, filters,
submodules, LFS downloads and symbolic links of the repository never take effect.
"""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

from . import config, files, proc
from .models import File, Inventory, ScanError

_SHA = re.compile(r"[0-9a-f]{40}")
_HEAD = 8192


@dataclass
class Copy:
    """A file under a neutral name (its number), so that nothing opens it by accident before the safety check."""

    file: File
    mode: str
    at: Path | None  # None: it was not copied
    head: bytes = b""


class Repository:
    def __init__(self, exe: Path, folder: Path, protocol: str = "https"):
        self.exe, self.folder, self.bare = exe, folder, folder / "bare"
        folder.mkdir(parents=True)
        (folder / "config").write_text("")
        (folder / "template").mkdir()
        self.env = proc.clean_env(folder / "home", {
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": str(folder / "config"), "GIT_TERMINAL_PROMPT": "0",
            "GCM_INTERACTIVE": "never", "GIT_ALLOW_PROTOCOL": protocol, "GIT_NO_REPLACE_OBJECTS": "1",
            **_network(),
        })
        self.options = ["-c", "credential.helper=", "-c", "gc.auto=0", "-c", "maintenance.auto=false",
                        "-c", "fetch.unpackLimit=1", "-c", "core.bigFileThreshold=1m", "-c", "pack.threads=1"]
        if proc.WINDOWS:
            self.options += ["-c", "http.sslBackend=schannel"]

    def _git(self, name: str, *args: str, cancel: proc.Cancel, watch=None) -> proc.Done:
        return proc.run([self.exe, *self.options, *args], cwd=self.folder, env=self.env,
                        out=self.folder / "out", name=name, cancel=cancel, watch=watch)

    def _pipe(self, *args: str, cancel: proc.Cancel):
        return proc.pipe([self.exe, *self.options, "--git-dir", str(self.bare), *args],
                         cwd=self.folder, env=self.env, cancel=cancel)

    def resolve(self, url: str, branch: str | None, cancel: proc.Cancel) -> tuple[str, str]:
        """(branch, commit) that the address means right now."""
        wanted = f"refs/heads/{branch}" if branch else "HEAD"
        done = self._git("resolve", "ls-remote", "--symref", url, wanted, cancel=cancel.within(config.RESOLVE_SECONDS))
        if not done.ok:
            raise _explain(done, cancel)
        for line in done.out.read_text("utf-8", "replace").splitlines():
            value, _, name = line.partition("\t")
            if name == "HEAD" and value.startswith("ref: refs/heads/"):
                branch = value.removeprefix("ref: refs/heads/")
            elif name == wanted and _SHA.fullmatch(value):
                return branch or "HEAD", value
        if branch:
            raise ScanError("no_branch", "This repository has no branch with that name.")
        raise ScanError("no_commits", "This repository has no commits yet, so there is nothing to scan.")

    def fetch(self, url: str, sha: str, cancel: proc.Cancel) -> None:
        if shutil.disk_usage(self.folder).free < config.MIN_FREE_DISK:
            raise ScanError("disk_full", "Less than 1 GB of disk space is free. Free some space and try again.")
        done = self._git("init", "init", "--bare", f"--template={self.folder / 'template'}", str(self.bare), cancel=cancel)
        if done.ok:
            done = self._git(
                "fetch", "--git-dir", str(self.bare), "fetch", "--depth=1", "--no-tags", "--no-recurse-submodules",
                url, sha, cancel=cancel.within(config.FETCH_SECONDS),
                watch=lambda: folder_size(self.bare) > config.MAX_DOWNLOAD)
        if done.stopped == "watch" or folder_size(self.bare) > config.MAX_DOWNLOAD:
            raise ScanError("too_large", f"The download is larger than {config.MAX_DOWNLOAD // config.MB} MB, "
                            "which is the most RepoDoctor reads.")
        if not done.ok:
            raise _explain(done, cancel)

    def _tree(self, sha: str, cancel: proc.Cancel):
        """(mode, object, size, path as bytes) of every entry. Read as a stream: a tiny tree can expand endlessly."""
        count, rest = 0, b""
        with self._pipe("ls-tree", "-r", "-l", "-z", "--full-tree", sha, cancel=cancel) as p:
            for chunk in p.chunks():
                *entries, rest = (rest + chunk).split(b"\0")
                for entry in entries:
                    count += 1
                    if count > config.MAX_FILES:
                        raise ScanError("too_many_files", f"This repository has more than {config.MAX_FILES:,} files, "
                                        "which is the most RepoDoctor reads.")
                    about, _, path = entry.partition(b"\t")
                    mode, _, oid, size = about.decode("ascii").split()
                    yield mode, oid, 0 if size == "-" else int(size), path
            if rest or p.process.wait(5) != 0:
                raise ScanError("git_failed", "Git could not list the files of this commit.")

    def copy_out(self, sha: str, folder: Path, root: Path, cancel: proc.Cancel) -> list[Copy]:
        """Copy every file to `folder` under a neutral name. `root` is where the readable ones will go later."""
        folder.mkdir()
        guard, seen, total = files.PathGuard(len(str(root))), set(), 0
        entries = []
        for mode, oid, size, raw in self._tree(sha, cancel):
            try:
                path, valid = raw.decode("utf-8"), True
            except UnicodeDecodeError:
                path, valid = raw.decode("utf-8", "backslashreplace"), False
            while path in seen:
                path += "?"
            seen.add(path)
            entries.append((mode, oid, size, path, guard.problem(mode, path, valid)))
        copies = []
        with self._pipe("cat-file", "--batch", cancel=cancel) as p:
            for number, (mode, oid, size, path, problem) in enumerate(entries):
                if mode == "160000" or size > config.MAX_ANY_FILE:
                    copies.append(Copy(File(path, size, problem or "too_large"), mode, None))
                    continue
                total += size
                if total > config.MAX_TOTAL:
                    raise ScanError("too_large", f"The files need more than {config.MAX_TOTAL // config.MB} MB, "
                                    "which is the most RepoDoctor reads.")
                p.send(oid.encode() + b"\n")
                if p.line().split() != [oid.encode(), b"blob", str(size).encode()]:
                    raise ScanError("git_failed", "Git could not read a file of this commit.")
                data = p.read(size)
                p.read(1)
                at, head = folder / str(number), data[:_HEAD]
                at.write_bytes(data)
                problem = problem or files.content_problem(path, head, size)
                copies.append(Copy(File(path, size, problem, not problem and files.is_generated(path, head)), mode, at, head))
        return copies


def build_workspace(copies: list[Copy], root: Path, cancel: proc.Cancel) -> Inventory:
    """After the safety check: move the files that the checks may read to their real names."""
    root.mkdir()
    real, result, lines = Path(os.path.realpath(root)), [], {}
    for copy in copies:
        cancel.check()
        file = copy.file
        if not file.skipped and copy.at:
            to = root / file.path
            try:
                to.parent.mkdir(parents=True, exist_ok=True)
                if not Path(os.path.realpath(to)).is_relative_to(real):
                    raise OSError
                data = copy.at.read_bytes()
                copy.at.replace(to)
                if files.language(file.path):
                    lines[file.path] = data.count(b"\n") + (data[-1:] not in (b"", b"\n"))
            except OSError:  # an antivirus program may have locked or removed it
                file = File(file.path, file.size, "not_written")
        result.append(file)
    return Inventory(result, lines)


def folder_size(folder: Path) -> int:
    total = 0
    for where, _, names in os.walk(folder):
        for name in names:
            try:
                total += os.stat(os.path.join(where, name)).st_size
            except OSError:
                pass  # Git renames temporary files while we look
    return total


def _network() -> dict[str, str]:
    """Proxy and certificate settings that Git needs to go online in a company network."""
    names = ("HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "GIT_SSL_CAINFO", "SSL_CERT_FILE")
    return {n: os.environ[n] for n in names if n in os.environ}


def _explain(done: proc.Done, cancel: proc.Cancel) -> ScanError:
    cancel.check()
    if done.stopped == "timed_out":
        return ScanError("network_slow", "GitHub took too long to answer. Try again in a few minutes.")
    if done.stopped == "memory":
        return ScanError("too_large", "Git needed more memory for this repository than RepoDoctor allows.")
    if done.stopped:
        return ScanError("git_failed", "Git could not be started.")
    said = done.err.read_bytes()[:20_000].lower()
    if any(s in said for s in (b"could not read username", b"authentication failed", b"not found")):
        return ScanError("not_found", "GitHub has no public repository at this address. It may be private, renamed or deleted.")
    return ScanError("network", "GitHub could not be reached. Check your internet connection.")
