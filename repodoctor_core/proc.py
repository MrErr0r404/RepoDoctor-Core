"""The only module that starts a program: always with a time limit, a memory limit and an empty environment."""

from __future__ import annotations

import os
import subprocess
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import psutil

from . import config

WINDOWS = os.name == "nt"
_POLL = 0.05
_LOOK = 0.25  # how often memory, output and disk are measured


class Stopped(Exception):
    """Work ended early: cancelled, timed_out, memory, output, watch or not_started."""

    def __init__(self, why: str):
        super().__init__(why)
        self.why = why


class Cancel:
    """A cancel button with a deadline. Everything that can take long watches one."""

    def __init__(self, deadline: float | None = None, event: threading.Event | None = None):
        self.deadline, self.event = deadline, event or threading.Event()

    def within(self, seconds: float) -> Cancel:
        end = time.monotonic() + seconds
        return Cancel(end if self.deadline is None else min(end, self.deadline), self.event)

    def why(self) -> str | None:
        if self.event.is_set():
            return "cancelled"
        return "timed_out" if self.deadline is not None and time.monotonic() >= self.deadline else None

    def check(self) -> None:
        if why := self.why():
            raise Stopped(why)


@dataclass(frozen=True)
class Done:
    stopped: str | None  # why it was stopped, None when it ended by itself
    code: int | None
    out: Path
    err: Path

    @property
    def ok(self) -> bool:
        return self.stopped is None and self.code == 0


def clean_env(home: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    """Built from nothing, so no token, proxy login or tool setting of the user leaks into a tool."""
    home.mkdir(parents=True, exist_ok=True)
    env = {name: str(home) for name in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "TMPDIR")}
    if WINDOWS:
        root = os.environ.get("SystemRoot", r"C:\Windows")
        env |= {"SystemRoot": root, "windir": root, "SystemDrive": os.environ.get("SystemDrive", "C:"),
                "PATH": rf"{root}\System32;{root}", "PATHEXT": ".COM;.EXE",
                # Otherwise Windows looks for programs in the current folder, which is the scanned repository.
                "NoDefaultCurrentDirectoryInExePath": "1"}
    else:
        env |= {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    return env | (extra or {})


def _popen(argv: Sequence[str | Path], **options) -> subprocess.Popen:
    args = [str(a) for a in argv]
    if not os.path.isabs(args[0]):
        raise ValueError("programs are started by their full path")
    flags = {"creationflags": subprocess.CREATE_NO_WINDOW} if WINDOWS else {"start_new_session": True}
    try:
        return subprocess.Popen(args, shell=False, **flags, **options)
    except OSError as exc:
        raise Stopped("not_started") from exc


def _family(pid: int) -> list[psutil.Process]:
    try:
        parent = psutil.Process(pid)
        return [parent, *parent.children(recursive=True)]
    except psutil.Error:
        return []


def _memory(pid: int) -> int:
    total = 0
    for p in _family(pid):
        try:
            total += p.memory_info().rss
        except psutil.Error:
            pass
    return total


def _kill(process: subprocess.Popen) -> None:
    for p in reversed(_family(process.pid)):
        try:
            p.kill()
        except psutil.Error:
            pass
    try:
        process.wait(5)
    except subprocess.TimeoutExpired:
        pass


def run(argv: Sequence[str | Path], *, cwd: Path, env: dict[str, str], out: Path, name: str, cancel: Cancel,
        stdin: bytes = b"", memory: int = config.MAX_MEMORY, watch: Callable[[], bool] | None = None) -> Done:
    """Run a program to its end, with its output in files. It is stopped when `watch` returns True."""
    out.mkdir(parents=True, exist_ok=True)
    files = [out / f"{name}.{end}" for end in ("in", "out", "err")]
    files[0].write_bytes(stdin)
    if why := cancel.why():
        return Done(why, None, *files[1:])
    with open(files[0], "rb") as fin, open(files[1], "wb") as fout, open(files[2], "wb") as ferr:
        try:
            process = _popen(argv, cwd=str(cwd), env=env, stdin=fin, stdout=fout, stderr=ferr)
        except Stopped as stop:
            return Done(stop.why, None, *files[1:])
        why, next_look = None, 0.0
        try:
            while process.poll() is None and not why:
                why = cancel.why()
                if not why and time.monotonic() >= next_look:
                    next_look = time.monotonic() + _LOOK
                    if _memory(process.pid) > memory:
                        why = "memory"
                    elif max(f.stat().st_size for f in files[1:]) > config.MAX_OUTPUT:
                        why = "output"
                    elif watch and watch():
                        why = "watch"
                if not why:
                    try:
                        process.wait(_POLL)
                    except subprocess.TimeoutExpired:
                        pass
        finally:
            _kill(process)
    return Done(why, None if why else process.returncode, *files[1:])


class Pipe:
    """A program that is talked to through pipes. Every read notices when the scan was stopped."""

    def __init__(self, process: subprocess.Popen, cancel: Cancel):
        self.process, self.cancel = process, cancel

    def send(self, data: bytes) -> None:
        self.process.stdin.write(data)
        self.process.stdin.flush()

    def line(self) -> bytes:
        found = self.process.stdout.readline(1000)
        self.cancel.check()
        return found

    def read(self, size: int) -> bytes:
        found = self.process.stdout.read(size)
        self.cancel.check()
        if len(found) != size:
            raise EOFError("the program ended early")
        return found

    def chunks(self) -> Iterator[bytes]:
        while found := self.process.stdout.read1(1 << 16):
            self.cancel.check()
            yield found
        self.cancel.check()


@contextmanager
def pipe(argv: Sequence[str | Path], *, cwd: Path, env: dict[str, str], cancel: Cancel) -> Iterator[Pipe]:
    cancel.check()
    process = _popen(argv, cwd=str(cwd), env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                     stderr=subprocess.DEVNULL)
    finished = threading.Event()

    def guard() -> None:
        # A read that waits cannot be interrupted. Killing the program ends it.
        while not finished.wait(_LOOK):
            if cancel.why() or _memory(process.pid) > config.MAX_MEMORY:
                _kill(process)
                return

    thread = threading.Thread(target=guard, daemon=True)
    thread.start()
    try:
        yield Pipe(process, cancel)
    finally:
        finished.set()
        thread.join()
        _kill(process)
        for end in (process.stdin, process.stdout):
            try:
                end.close()
            except OSError:
                pass
