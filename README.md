# RepoDoctor Core

RepoDoctor Core checks a public GitHub repository on your own computer. It downloads one commit, looks for dangerous files, runs six checks and shows a report with a score out of 100. It never runs the code of the repository.

It is a new, smaller version of [RepoDoctor](https://github.com/MrErr0r404/RepoDoctor), written again from its ideas and rules.

## Install

You need Windows, [Python 3.12 or newer](https://www.python.org) and [Git](https://git-scm.com). Two more tools are optional:

- [Node.js](https://nodejs.org) checks JavaScript and TypeScript code.
- [Gitleaks](https://github.com/gitleaks/gitleaks) finds many more kinds of passwords and keys. Without it, the score is at most 89 and reports show no code. `winget install gitleaks` installs it.

Then double-click `setup.bat`. Run it again after you install Node.js.

## Use

Double-click `Start RepoDoctor.bat`. Your browser opens http://127.0.0.1:8770. The first time, it also runs the setup if you skipped it. Paste an address such as `https://github.com/owner/project`, or add `/tree/branch` for another branch. Close the black window to stop.

**Export PDF** in a report opens the print window of the browser. Choose "Save as PDF" there. The file has every check, result and problem of the report.

On Linux or macOS: `python3 -m venv .venv`, `.venv/bin/pip install -r requirements.txt`, `npm ci --ignore-scripts --prefix tools/eslint`, `.venv/bin/python -m repodoctor_core --open`.

## How it works

| Step | File | What happens |
|---|---|---|
| 1 | `address.py` | Reads the address and builds a new one from its valid parts |
| 2 | `gitrepo.py` | Downloads one commit without checking it out, and copies its files under neutral names |
| 3 | `safety.py` | Looks for archive bombs, XML bombs, disguised programs, and suspicious scripts and links. A threat stops the scan. |
| 4 | `checks/` | Passwords and keys, packages, Python, JavaScript, README and links, all at the same time |
| 5 | `score.py` | Gives points for seven areas |
| 6 | `redact.py` | Removes everything that looks like a password or key |
| 7 | `store.py` | Stores the report as one piece |

`scanner.py` runs these steps, `api.py` is the web server, and `frontend/` is the page. `proc.py` is the only file that starts programs, always with a time and memory limit and an empty environment. `child.py` runs steps that open hostile files in a separate process. All limits are in `config.py`.

One rule decides everything: a gap must never look like a good result. If something could not be read, the report says so, and the score is at most 89.

## What it does not do

- The original also has private repositories, a Fix button, a search in old versions, a Java check, ClamAV, a score history and an installer. This version does not.
- It does not look for known viruses.
- The original uses Windows Job Objects to limit tools. This version measures them four times a second and stops them, which is less strict.
- Scan only repositories you own or trust. Nothing found is not a proof that a repository is safe.

## Data

GitHub receives the address, and osv.dev the names and versions of packages. Reports are in the folder `.repodoctor-core` in your user folder. Delete that folder to delete everything. The downloaded code is deleted after each scan.

## Development

- Tests: `.venv\Scripts\python.exe -m pip install -r requirements-dev.txt`, then `.venv\Scripts\python.exe -m pytest`
- Page: run `npm ci` and `npm run build` in `frontend`. The finished page is already in `frontend/dist`.

## License

MIT, see `LICENSE`. The design, rules and score come from RepoDoctor, whose copyright notice is kept there.
