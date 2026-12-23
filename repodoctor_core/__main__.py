"""Starts RepoDoctor Core: python -m repodoctor_core"""

from __future__ import annotations

import logging
import shutil
import socket
import sys
import webbrowser
from logging.handlers import RotatingFileHandler
from pathlib import Path

import uvicorn

from . import api, config
from .checks import ALL
from .models import Tools
from .scanner import Worker
from .store import Store


def find_tools() -> Tools:
    def find(name: str) -> Path | None:
        beside = Path(sys.executable).with_name(name + (".exe" if sys.platform == "win32" else ""))
        found = str(beside) if beside.exists() else shutil.which(name)
        if not found:
            return None
        path = Path(found).resolve()
        shim = path.with_suffix(".shim")  # Scoop puts a small starter on the PATH. Use the real program.
        if shim.exists():
            path = Path(shim.read_text("utf-8").partition('"')[2].partition('"')[0])
        return path if sys.platform != "win32" or path.suffix.lower() == ".exe" else None

    return Tools(git=find("git"), ruff=find("ruff"), node=find("node"), gitleaks=find("gitleaks"))


def main() -> int:
    address = f"http://{config.HOST}:{config.PORT}"
    try:
        # The open port also shows that no other RepoDoctor Core is running.
        listener = socket.create_server((config.HOST, config.PORT))
    except OSError:
        print(f"Port {config.PORT} is in use. If RepoDoctor Core is already running, open {address}", file=sys.stderr)
        return 1
    config.DATA.mkdir(exist_ok=True)
    handler = RotatingFileHandler(config.DATA / "repodoctor.log", maxBytes=1_000_000, backupCount=2, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logging.getLogger("repodoctor").addHandler(handler)
    logging.getLogger("repodoctor").setLevel(logging.INFO)

    tools = find_tools()
    store = Store(config.DATA / "reports.sqlite3")
    worker = Worker(store, config.DATA / "work", tools, [check(tools) for check in ALL])
    print(f"RepoDoctor Core is running at {address}\nKeep this window open. Press Ctrl+C to stop.")
    if "--open" in sys.argv[1:]:
        webbrowser.open(address)
    server = uvicorn.Server(uvicorn.Config(api.create(store, worker, config.PAGE), access_log=False, log_level="warning"))
    try:
        server.run(sockets=[listener])
    except KeyboardInterrupt:
        pass
    store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
