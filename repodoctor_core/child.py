"""Runs the parts of RepoDoctor that open hostile files, in a process that can be stopped."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from . import config, proc

_FOLDER = str(config.ROOT)


def call(task: str, job: dict, scratch: Path, cancel: proc.Cancel) -> dict:
    """Do `task` in a child process. Raises Stopped, also when it crashed or its answer makes no sense."""
    env = proc.clean_env(scratch / "home", {"PYTHONPATH": _FOLDER, "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"})
    done = proc.run([sys.executable, "-P", "-s", "-m", "repodoctor_core.child", task], cwd=scratch, env=env, out=scratch,
                    name=task, cancel=cancel, stdin=json.dumps(job).encode(), memory=config.MAX_CHILD_MEMORY)
    if done.stopped:
        raise proc.Stopped(done.stopped)
    try:
        if done.code != 0:
            raise ValueError
        return json.loads(done.out.read_bytes())
    except ValueError:
        raise proc.Stopped("crashed") from None


def main() -> None:
    from . import markdown, safety

    tasks = {"safety": safety.inspect, "links": markdown.check_links, "readme": markdown.check_readme}
    answer = tasks[sys.argv[1]](json.loads(sys.stdin.buffer.read()))
    sys.stdout.buffer.write(json.dumps(answer).encode())


if __name__ == "__main__":
    main()
