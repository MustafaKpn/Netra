"""``netra --update`` and ``--check-update``.

Updates come from the project's GitHub Releases page. Nothing here runs
unless the user asks for it on the command line: the app never checks for
updates on its own.

What happens on ``--update``:
  1. Ask GitHub which release is the newest.
  2. Stop if this copy is already up to date.
  3. Pick the right file for how this copy was installed (.deb or wheel).
  4. Download it, and check it against the SHA-256 that GitHub publishes.
  5. Show the install command, ask for confirmation, and run it.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

from . import __version__

REPO = "MustafaKpn/netra"
LATEST_URL = f"https://api.github.com/repos/{REPO}/releases/latest"
RELEASES_PAGE = f"https://github.com/{REPO}/releases"
# Downloads are only accepted from this project's own release files.
DOWNLOAD_PREFIX = f"https://github.com/{REPO}/releases/download/"
MAX_DOWNLOAD_BYTES = 60 * 1024 * 1024
TIMEOUT = 20
USER_AGENT = "netra-updater"


def from_this_project(url: str) -> bool:
    """Is this address one of this project's own release files?

    GitHub ignores capital letters in the owner and repository name, and
    writes them as the owner typed them ("MustafaKpn/Netra"), so the
    comparison ignores them too.
    """
    return str(url).lower().startswith(DOWNLOAD_PREFIX.lower())


class UpdateError(Exception):
    """A problem the user should read, in plain words."""


# ---------------------------------------------------------------- versions
def parse_version(text: str) -> tuple[int, ...]:
    """'v1.2.0' -> (1, 2, 0). Anything that is not a number counts as 0."""
    parts = re.findall(r"\d+", text.split("+")[0])
    return tuple(int(p) for p in parts[:4]) or (0,)


def is_newer(candidate: str, current: str = __version__) -> bool:
    return parse_version(candidate) > parse_version(current)


# ---------------------------------------------------------------- how was it installed?
def install_kind(package_dir: Path | None = None) -> str:
    """How this copy got onto the computer: 'deb', 'pipx', 'pip' or 'source'."""
    package_dir = (package_dir or Path(__file__).parent).resolve()
    text = str(package_dir)
    if text.startswith("/usr/lib/python3/dist-packages/"):
        return "deb"
    if "/pipx/venvs/" in text:
        return "pipx"
    if "site-packages" in package_dir.parts or "dist-packages" in package_dir.parts:
        return "pip"
    return "source"       # running from a downloaded folder (git clone)


# ---------------------------------------------------------------- talking to GitHub
def _get(url: str) -> bytes:
    request = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        return response.read(MAX_DOWNLOAD_BYTES + 1)


def latest_release(fetch=_get) -> dict:
    """The newest published release: {'version', 'tag', 'assets', 'url'}."""
    try:
        data = json.loads(fetch(LATEST_URL))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise UpdateError(
                "No published release was found yet.\n"
                f"Check {RELEASES_PAGE} or update from the source folder with: git pull"
            ) from exc
        if exc.code in (403, 429):
            raise UpdateError("GitHub is limiting requests right now. Try again in a"
                              " few minutes.") from exc
        raise UpdateError(f"GitHub answered with an error ({exc.code}).") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise UpdateError(f"Could not reach GitHub: {getattr(exc, 'reason', exc)}") from exc
    except ValueError as exc:
        raise UpdateError("GitHub sent an answer that could not be read.") from exc
    tag = str(data.get("tag_name", ""))
    if not tag:
        raise UpdateError("The newest release has no version tag.")
    return {"version": tag.lstrip("v"), "tag": tag, "url": data.get("html_url", RELEASES_PAGE),
            "assets": data.get("assets") or []}


def pick_asset(assets: list[dict], kind: str) -> dict:
    """Choose the release file that matches how this copy was installed."""
    ending = ".deb" if kind == "deb" else ".whl"
    for asset in assets:
        name, url = str(asset.get("name", "")), str(asset.get("browser_download_url", ""))
        if name.endswith(ending) and "/" not in name and from_this_project(url):
            return asset
    raise UpdateError(f"The newest release has no {ending} file to install.\n"
                      f"See {RELEASES_PAGE}")


def download(asset: dict, folder: Path, fetch=_get) -> Path:
    """Download one release file and verify its checksum. Returns its path."""
    url = asset["browser_download_url"]
    if not from_this_project(url):
        raise UpdateError("Refusing to download from an unexpected address.")
    try:
        data = fetch(url)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise UpdateError(f"The download failed: {getattr(exc, 'reason', exc)}") from exc
    if len(data) > MAX_DOWNLOAD_BYTES:
        raise UpdateError("The download is larger than expected; stopping.")
    expected_size = asset.get("size")
    if isinstance(expected_size, int) and expected_size != len(data):
        raise UpdateError("The download is incomplete; try again.")
    digest = str(asset.get("digest") or "")       # "sha256:<hex>", published by GitHub
    if digest.startswith("sha256:"):
        if hashlib.sha256(data).hexdigest() != digest.split(":", 1)[1].lower():
            raise UpdateError("The downloaded file does not match its published"
                              " checksum. Nothing was installed.")
        print("  checksum verified (SHA-256)")
    else:
        print("  note: GitHub published no checksum for this file, so it was not verified")
    path = folder / Path(asset["name"]).name
    path.write_bytes(data)
    path.chmod(0o644)
    return path


# ---------------------------------------------------------------- installing
def install_command(kind: str, path: Path) -> list[str]:
    if kind == "deb":
        command = ["apt-get", "install", "-y", str(path)]
        return command if os.geteuid() == 0 else ["sudo", *command]
    if kind == "pipx":
        return ["pipx", "install", "--force", "--system-site-packages", str(path)]
    in_venv = sys.prefix != sys.base_prefix
    return [sys.executable, "-m", "pip", "install", "--upgrade",
            *([] if in_venv else ["--user"]), str(path)]


def _confirm(question: str) -> bool:
    if not sys.stdin.isatty():
        return False
    try:
        return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")
    except (EOFError, KeyboardInterrupt):
        print()
        return False


# ---------------------------------------------------------------- commands
def check_update(fetch=_get, out=sys.stdout) -> int:
    """Print whether a newer version exists. Exit code 0 = up to date, 10 = update available."""
    try:
        release = latest_release(fetch)
    except UpdateError as exc:
        print(exc, file=out)
        return 1
    if is_newer(release["version"]):
        print(f"Version {release['version']} is available (you have {__version__}).\n"
              f"Install it with: netra --update\n"
              f"What changed:    {release['url']}", file=out)
        return 10
    print(f"You have the newest version ({__version__}).", file=out)
    return 0


def run_update(assume_yes: bool = False, fetch=_get) -> int:
    kind = install_kind()
    print(f"Installed version: {__version__} ({_KIND_WORDS[kind]})")
    try:
        release = latest_release(fetch)
        if not is_newer(release["version"]):
            print(f"You already have the newest version ({__version__}).")
            return 0
        print(f"Newest version:    {release['version']}   {release['url']}")
        if kind == "source":
            folder = Path(__file__).resolve().parents[2]
            print("\nThis copy runs straight from a downloaded folder, so update that folder:\n"
                  f"  cd {folder}\n  git pull")
            return 0
        asset = pick_asset(release["assets"], kind)
        if kind == "pipx" and not shutil.which("pipx"):
            raise UpdateError("pipx was used to install this copy but is no longer found.")
        with tempfile.TemporaryDirectory(prefix="netra-update-") as tmp:
            os.chmod(tmp, 0o755)          # apt's download user must be able to read it
            print(f"\nDownloading {asset['name']} …")
            path = download(asset, Path(tmp), fetch)
            command = install_command(kind, path)
            print(f"\nThis will run:\n  {' '.join(command)}")
            if not assume_yes and not _confirm("Install it now?"):
                print("Nothing was installed. (Add --yes to skip this question.)")
                return 1
            result = subprocess.run(command, check=False)
        if result.returncode != 0:
            print(f"\nThe installer stopped with an error (code {result.returncode})."
                  " The old version is still in place.")
            return result.returncode
    except UpdateError as exc:
        print(f"\n{exc}")
        return 1
    print(f"\nUpdated to {release['version']}. Close Netra and open it"
          " again to use the new version.")
    return 0


_KIND_WORDS = {
    "deb": "system package", "pipx": "installed with pipx",
    "pip": "installed with pip", "source": "running from a source folder",
}
