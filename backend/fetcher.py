"""Fast, safe retrieval of source files.

* GitHub repos are streamed as a gzip tarball (codeload) and filtered in
  memory: no ``git clone``, no history, nothing written to disk.
* ZIP uploads are read in memory with size limits (zip-bomb safe).
* Other https Git hosts fall back to a shallow ``git clone --depth 1``.
"""

from __future__ import annotations

import io
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass, field
from urllib.parse import quote

import httpx

from scanner import MAX_FILE_BYTES, decode, file_kind, should_skip_path

# Limits sized for small containers (e.g. Render free tier, 512 MB RAM); override via env.
MAX_ARCHIVE_BYTES = int(os.getenv("MAX_ARCHIVE_MB", "500")) * 1024 * 1024   # compressed download cap
MAX_TOTAL_TEXT = int(os.getenv("MAX_TEXT_MB", "80")) * 1024 * 1024         # source text kept in memory
MAX_FILES = int(os.getenv("MAX_FILES", "15000"))
_NAME = r"[A-Za-z0-9_.\-]+"
# github.com/<owner>/<repo>[.git][/tree|blob/<ref>[/<path>]][/anything-else]  (https, http, ssh, bare)
_GITHUB = re.compile(
    rf"^(?:(?:https?|git|ssh)://)?(?:[\w.\-]+@)?(?:www\.)?github\.com[/:](?P<owner>{_NAME})/(?P<repo>{_NAME}?)(?:\.git)?"
    rf"(?:/(?:tree|blob|commit)/(?P<rest>[^?#]+)|/[^?#]*)?(?:[?#].*)?$",
    re.IGNORECASE,
)
_SHORT = re.compile(rf"^(?P<owner>{_NAME})/(?P<repo>{_NAME})$")
_GITLAB = re.compile(r"^(?:https?://)?(?:www\.)?gitlab\.com/(?P<path>[\w.\-]+(?:/[\w.\-]+)+?)(?:\.git)?(?:/-/(?:tree|blob)/(?P<ref>[^/?#]+)(?:/(?P<sub>[^?#]*))?)?/?(?:[?#].*)?$", re.I)
_BITBUCKET = re.compile(rf"^(?:https?://)?(?:[\w.\-]+@)?bitbucket\.org/(?P<owner>{_NAME})/(?P<repo>{_NAME}?)(?:\.git)?(?:/src/(?P<ref>[^/?#]+)[^?#]*)?/?(?:[?#].*)?$", re.I)
_GENERIC_HTTPS = re.compile(r"^https://[A-Za-z0-9.\-]+(?::\d+)?/[A-Za-z0-9_.\-/~%]+$")


class FetchError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass
class Source:
    files: dict[str, str] = field(default_factory=dict)
    target: str = ""
    kind: str = ""                 # github | upload | git
    ref: str | None = None
    bytes_read: int = 0
    skipped_large: int = 0
    truncated: bool = False


class _Collector:
    def __init__(self, src: Source, subpath: str | None = None):
        self.src = src
        self.subpath = subpath.strip("/") if subpath else None

    def want(self, path: str, size: int) -> bool:
        if self.subpath and not (path == self.subpath or path.startswith(self.subpath + "/")):
            return False
        if size > MAX_FILE_BYTES:
            if file_kind(path):
                self.src.skipped_large += 1
            return False
        return bool(file_kind(path)) and not should_skip_path(path)

    def add(self, path: str, data: bytes) -> bool:
        """Store a file; returns False once limits are reached."""
        if len(self.src.files) >= MAX_FILES or self.src.bytes_read + len(data) > MAX_TOTAL_TEXT:
            self.src.truncated = True
            return False
        text = decode(data)
        if text is None:
            return True
        # minified / generated bundles: one enormous line, no value for review
        if len(text) > 20_000 and text.count("\n") < len(text) / 2_000:
            return True
        self.src.files[path] = text
        self.src.bytes_read += len(data)
        return True


def parse_github(url: str) -> tuple[str, str, str | None, str | None] | None:
    """Return (owner, repo, ref, subpath). For /tree/<rest>, the first segment is
    taken as the ref; fetch_github retries with longer refs (branches like feature/x)."""
    url = url.strip()
    m = _GITHUB.match(url) or _SHORT.match(url)
    if not m:
        return None
    d = m.groupdict()
    rest = (d.get("rest") or "").strip("/")
    if not rest:
        return d["owner"], d["repo"], None, None
    ref, _, path = rest.partition("/")
    return d["owner"], d["repo"], ref, path or None


def _ref_candidates(ref: str | None, subpath: str | None) -> list[tuple[str | None, str | None]]:
    if not ref:
        return [(None, None)]
    parts = [ref] + (subpath.split("/") if subpath else [])
    return [("/".join(parts[:i]), "/".join(parts[i:]) or None) for i in range(1, min(len(parts), 4) + 1)]


class _StreamReader(io.RawIOBase):
    """Adapts an httpx byte iterator to a file object for tarfile streaming."""

    def __init__(self, iterator, limit: int):
        self._it = iterator
        self._buf = b""
        self._limit = limit
        self._read = 0
        self.exceeded = False

    def readable(self):
        return True

    def readinto(self, b):
        while not self._buf:
            try:
                chunk = next(self._it)
            except StopIteration:
                return 0
            self._read += len(chunk)
            if self._read > self._limit:   # stop reading; caller keeps the partial result
                self.exceeded = True
                return 0
            self._buf = chunk
        n = min(len(b), len(self._buf))
        b[:n] = self._buf[:n]
        self._buf = self._buf[n:]
        return n


class _NotFound(Exception):
    pass


def _stream_tarball(url: str, headers: dict, src: Source, subpath: str | None, host: str) -> None:
    col = _Collector(src, subpath)
    timeout = httpx.Timeout(20.0, read=90.0)
    try:
        with httpx.stream("GET", url, headers=headers, follow_redirects=True, timeout=timeout) as resp:
            if resp.status_code == 404:
                raise _NotFound()
            if resp.status_code in (401, 403):
                raise FetchError(403, f"{host} refused access. The repository may be private; set a token on the server to scan private repositories.")
            if resp.status_code == 429:
                raise FetchError(429, f"{host} rate limit reached. Try again in a minute.")
            if resp.status_code >= 400:
                raise FetchError(502, f"{host} returned HTTP {resp.status_code}.")
            reader = _StreamReader(resp.iter_bytes(256 * 1024), MAX_ARCHIVE_BYTES)
            stream = io.BufferedReader(reader, 1024 * 1024)
            with tarfile.open(fileobj=stream, mode="r|gz") as tar:
                for member in tar:
                    if not member.isfile():
                        continue
                    path = member.name.split("/", 1)[-1]  # drop "<repo>-<sha>/" prefix
                    if not col.want(path, member.size):
                        continue
                    fh = tar.extractfile(member)
                    if fh is None:
                        continue
                    if not col.add(path, fh.read()):
                        break
            if reader.exceeded:
                src.truncated = True
    except httpx.TimeoutException:
        if src.files:
            src.truncated = True
            return
        raise FetchError(504, f"Timed out downloading the repository from {host}.")
    except httpx.HTTPError as exc:
        raise FetchError(502, f"Network error contacting {host}: {exc.__class__.__name__}")
    except (tarfile.TarError, EOFError, OSError) as exc:
        if src.files:          # partial archive: keep what was read
            src.truncated = True
            return
        raise FetchError(502, f"{host} returned an unreadable archive ({exc.__class__.__name__}).")


def fetch_github(owner: str, repo: str, ref: str | None, subpath: str | None) -> Source:
    token = os.getenv("GITHUB_TOKEN", "").strip()
    headers = {"User-Agent": "CryptoPulse-CBOM-Scanner"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    for cand_ref, cand_path in _ref_candidates(ref, subpath):
        if token:
            url = f"https://api.github.com/repos/{owner}/{repo}/tarball/{cand_ref or ''}".rstrip("/")
        else:
            url = f"https://codeload.github.com/{owner}/{repo}/tar.gz/{cand_ref or 'HEAD'}"
        src = Source(target=f"github.com/{owner}/{repo}", kind="github", ref=cand_ref)
        try:
            _stream_tarball(url, headers, src, cand_path, "GitHub")
            return src
        except _NotFound:
            continue
    if ref:
        raise FetchError(404, f"Branch or tag '{ref}' was not found in github.com/{owner}/{repo}.")
    hint = "" if token else " Private repositories need a GITHUB_TOKEN configured on the server."
    raise FetchError(404, f"Repository github.com/{owner}/{repo} was not found or is private.{hint}")


def fetch_gitlab(path: str, ref: str | None, subpath: str | None = None) -> Source:
    name = path.rsplit("/", 1)[-1]
    r = ref or "HEAD"
    src = Source(target=f"gitlab.com/{path}", kind="gitlab", ref=ref)
    try:
        query = f"?path={quote(subpath)}" if subpath else ""   # server-side subfolder filter
        _stream_tarball(f"https://gitlab.com/{path}/-/archive/{r}/{name}-{r}.tar.gz{query}",
                        {"User-Agent": "CryptoPulse-CBOM-Scanner"}, src, subpath, "GitLab")
    except _NotFound:
        raise FetchError(404, f"Repository gitlab.com/{path} was not found or is private.")
    return src


def fetch_bitbucket(owner: str, repo: str, ref: str | None) -> Source:
    src = Source(target=f"bitbucket.org/{owner}/{repo}", kind="bitbucket", ref=ref)
    try:
        _stream_tarball(f"https://bitbucket.org/{owner}/{repo}/get/{ref or 'HEAD'}.tar.gz",
                        {"User-Agent": "CryptoPulse-CBOM-Scanner"}, src, None, "Bitbucket")
    except _NotFound:
        raise FetchError(404, f"Repository bitbucket.org/{owner}/{repo} was not found or is private.")
    return src


def read_zip(data: bytes, filename: str = "upload.zip") -> Source:
    if len(data) > MAX_ARCHIVE_BYTES:
        raise FetchError(413, "Upload exceeds the 300 MB limit.")
    src = Source(target=filename, kind="upload")
    col = _Collector(src)
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise FetchError(400, "The uploaded file is not a valid ZIP archive.")
    infos = [i for i in zf.infolist() if not i.is_dir()]
    names = [i.filename.replace("\\", "/") for i in infos]
    # strip a single common top-level folder ("project-main/...")
    tops = {n.split("/", 1)[0] for n in names if "/" in n}
    strip = len(tops) == 1 and all("/" in n for n in names)
    total = 0
    for info_, name in zip(infos, names):
        path = name.split("/", 1)[1] if strip else name
        if path.startswith("/") or ".." in path.split("/") or not col.want(path, info_.file_size):
            continue
        total += info_.file_size
        if total > MAX_TOTAL_TEXT:
            src.truncated = True
            break
        if not col.add(path, zf.read(info_)):
            break
    return src


def _rm_readonly(func, path, _):
    os.chmod(path, stat.S_IWRITE)
    func(path)


def fetch_git(url: str) -> Source:
    """Shallow clone for non-GitHub https hosts (GitLab, Bitbucket, ...)."""
    if not _GENERIC_HTTPS.match(url):
        raise FetchError(400, "Only https:// Git URLs are supported.")
    tmp = tempfile.mkdtemp(prefix="cbom-")
    try:
        cmd = ["git", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
               "clone", "--depth", "1", "--single-branch", "--no-tags", "--", url, tmp]
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, env=env)
        except FileNotFoundError:
            raise FetchError(501, "This server cannot clone non-GitHub repositories (git is not installed). Upload a ZIP instead.")
        except subprocess.TimeoutExpired:
            raise FetchError(504, "Repository clone timed out.")
        if proc.returncode != 0:
            msg = proc.stderr.lower()
            if "not found" in msg or "does not exist" in msg:
                raise FetchError(404, "Repository not found.")
            if "authentication" in msg or "username" in msg or "403" in msg:
                raise FetchError(403, "The repository is private or requires authentication.")
            raise FetchError(400, "Could not clone the repository. Check that the URL is correct and public.")
        src = Source(target=url.split("://", 1)[1], kind="git")
        col = _Collector(src)
        for root, dirs, files in os.walk(tmp):
            dirs[:] = [d for d in dirs if d != ".git"]
            for fn in files:
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, tmp).replace("\\", "/")
                try:
                    size = os.path.getsize(full)
                except OSError:
                    continue
                if col.want(rel, size):
                    with open(full, "rb") as fh:
                        if not col.add(rel, fh.read()):
                            return src
        return src
    finally:
        shutil.rmtree(tmp, onerror=_rm_readonly)


def fetch_repo(url: str) -> Source:
    url = (url or "").strip()
    if not url or url.startswith("-") or any(c.isspace() for c in url):
        raise FetchError(400, "Enter a repository URL such as https://github.com/owner/repo.")
    gh = parse_github(url)
    if gh:
        return fetch_github(*gh)
    if m := _GITLAB.match(url):
        return fetch_gitlab(re.sub(r"\.git$", "", m["path"]), m["ref"], (m["sub"] or "").strip("/") or None)
    if m := _BITBUCKET.match(url):
        return fetch_bitbucket(m["owner"], m["repo"], m["ref"])
    if not url.startswith("https://"):
        url = "https://" + url.split("://", 1)[-1]
    return fetch_git(url)
