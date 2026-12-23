"""Every limit, timeout and path in one place. Sizes are bytes, times are seconds."""

from pathlib import Path

MB = 1024 * 1024
ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
PAGE = ROOT / "frontend" / "dist"
DATA = Path.home() / ".repodoctor-core"  # separate from the original RepoDoctor

HOST, PORT = "127.0.0.1", 8770

# A whole scan. The reserve is kept back so that a report is written even when a check is slow.
SCAN_SECONDS = 300
RESERVE_SECONDS = 20
MAX_WAITING = 10

# Download
RESOLVE_SECONDS = 20
FETCH_SECONDS = 150
MAX_DOWNLOAD = 250 * MB
MIN_FREE_DISK = 1024 * MB
MAX_FILES = 50_000
MAX_TOTAL = 400 * MB  # all files together, unpacked from Git
MAX_PATH = 240

# One file
MAX_TEXT_FILE = 2 * MB
MAX_LOCKFILE = 20 * MB
MAX_ANY_FILE = 50 * MB  # a larger one is reported, but not opened

# Safety check
MAX_UNPACKED = 500 * MB  # all archives of a repository together
MAX_MEMBER = 16 * MB  # a larger archive member is measured, but not looked into
MAX_ARCHIVE_DEPTH = 3
MAX_ARCHIVE_ENTRIES = 20_000
MAX_FOLDER_DEPTH = 64
BOMB_RATIO = 100
SAFETY_SECONDS = 120

# Programs that RepoDoctor starts
MAX_MEMORY = 3 * 1024 * MB
MAX_CHILD_MEMORY = 1024 * MB
MAX_OUTPUT = 64 * MB
CHECK_SECONDS = {"ruff": 60, "eslint": 120, "secrets": 120, "packages": 90, "readme": 30, "links": 30}

# Report
MAX_FINDINGS = 1000  # kept for each check. All are counted.
EXCERPT_CONTEXT = 2
EXCERPT_LINES = 8
EXCERPT_WIDTH = 240
