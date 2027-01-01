# Installing the external tools

RedOps drives external binaries (`rustscan`, `httpx`, `subfinder`, `dnsx`, `nuclei`, `ffuf`, ...). A tool that is missing is
listed as "not run" in the report and never stops an engagement, but the capability it provides does not run.

Nothing is downloaded when you `pip install` RedOps. You (or the Dockerfile) install tools on purpose:

```
redops tools check               # what is present, where, and what the lock would install
redops tools install             # every tool the lock pins, for this platform
redops tools install httpx       # one tool
```

## The lock

`redops/toolchain/tools.lock.json` is the one place that decides which release of each tool RedOps installs. Each
entry has the release asset URL and SHA-256 per platform (`linux-amd64`, `linux-arm64`):

- The installer downloads the file into memory, compares its SHA-256 with the lock **before opening the archive**,
  and installs nothing on a mismatch.
- Only the one file the lock names (`member`) is taken out of the archive, by its file name, never by a path from
  the archive. It is written with mode 0755 into the bin directory and replaces any older copy atomically.
- URLs must be `https` on `github.com` or GitHub's release hosts, and a redirect to any other host is refused.
- An entry with no version and checksums (not pinned yet) is skipped with a message: nothing is downloaded without a
  checksum. A platform with no pin is skipped too; install that tool with your package manager.

The bin directory is `~/.redops/bin` (`REDOPS_BIN_DIR` overrides). RedOps puts it at the front of `PATH` for its own
processes, so discovery and every adapter find the tools there. Add it to your shell `PATH` to use them yourself.

`nmap` and `sqlmap` have no pinned release and come from your OS packages (the Dockerfile installs them with apt);
so does `nikto` if you use it. Every other tool RedOps has an adapter for is pinned: `rustscan`, `amass` (held at 4.2.0,
the last release whose command line the adapter supports; 5.x is a rewrite), `ffuf`, `httpx`, `subfinder`, `dnsx`,
`nuclei`, `naabu`, `katana`, `gobuster` and `gau`. `feroxbuster` has no adapter because its releases publish no checksum
file, so a download could not be verified.

Some projects publish checksums under their own file names, so `update_tools_lock.py` cannot find them by itself
(`rustscan`, `amass`, `naabu`, `katana`, `gobuster`, `gau`). Those pins were checked by hand against the project's
published checksums, and the script's header says how; re-pin them the same way.

## nuclei templates

`nuclei` needs its template set (a separate, unpinned git checkout nuclei manages itself — there is no
fixed release/checksum to verify it against, unlike the binary) to scan at all; with none it fails every
run with `no templates provided for scan`. `NucleiAdapter.prepare()` checks `~/nuclei-templates` and runs
`nuclei -update-templates` once per process if it looks empty, best effort. That needs network access to
GitHub; if it is not available (offline host, a scoped proxy token, a blocked network policy), fetch the
templates yourself — `nuclei -update-templates`, or put a copy at `~/nuclei-templates` (nuclei's own default
location) — before running `vuln_scan`.

## Docker

```
docker build -t redops .
docker run --rm redops tools check
```

The image installs the lock for its architecture as part of the build, so a download that does not match its hash
fails the build, and runs as a non-root user. CI builds it and checks that `ffuf` is in it.

## Keeping the lock current

`.github/workflows/update-tools-lock.yml` runs weekly (and on demand from the Actions tab). It runs
`scripts/update_tools_lock.py`, which for each tool finds the latest GitHub release, reads the project's own published
`<tool>_<version>_checksums.txt`, downloads every asset and checks that it matches that file, and writes the version,
URLs and hashes into the lock. If the lock changed, the job pushes the `chore/update-tools-lock` branch and opens a pull
request. It never merges anything. A tool whose download does not match its published checksum is left unchanged and
fails the job.

To pin by hand or without CI: `python scripts/update_tools_lock.py --version httpx=X.Y.Z`, or
`python scripts/update_tools_lock.py --upgrade` to move everything to the latest release.

Things to know about the job:

- The repository needs *Settings → Actions → General → Allow GitHub Actions to create and approve pull requests*
  turned on, or the last step cannot open the PR (the branch is still pushed).
- GitHub does not start the CI checks on a pull request opened with the default token. Close and reopen it to run them.
- Review the version changes before merging: the checksums prove that the files are the ones the project published,
  not that the project's release is safe.
