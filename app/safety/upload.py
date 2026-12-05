"""Safe file upload, zip extraction (zip-slip/zip-bomb/symlink), and GitHub fetch."""
from __future__ import annotations

import io
import os
import re
import shutil
import stat
import tempfile
import zipfile
from pathlib import Path

from app.config import get_settings
from app.safety.ssrf import safe_fetch

ALLOWED_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
    ".php", ".java", ".cs", ".go", ".rb", ".rs",
    ".html", ".htm", ".css", ".scss", ".vue", ".svelte",
    ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env",
    ".xml", ".sql", ".sh", ".bash", ".ps1",
    ".md", ".txt", ".lock", ".sum", ".mod",
    ".tf", ".tfvars", ".hcl",
    ".dockerfile",
}

ALLOWED_FILENAMES = {
    "dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "requirements.txt",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "pom.xml",
    "composer.json",
    "composer.lock",
    "go.mod",
    "go.sum",
    ".env",
    ".env.example",
    ".gitignore",
    "procfile",
    "makefile",
}

GITHUB_REPO_RE = re.compile(
    r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)


class UploadSafetyError(ValueError):
    """Raised when an uploaded file, archive, or repo violates safety constraints."""


def is_allowed_filename(filename: str) -> bool:
    """Check if a filename has an allowed extension or exact safe filename."""
    lower = Path(filename).name.lower()
    if lower in ALLOWED_FILENAMES:
        return True
    ext = Path(lower).suffix
    return ext in ALLOWED_EXTENSIONS


def create_scan_temp_dir() -> Path:
    """Create an isolated temporary directory for a scan (under /tmp in serverless mode)."""
    settings = get_settings()
    if settings.temp_base_dir is not None:
        settings.temp_base_dir.mkdir(parents=True, exist_ok=True)
        return Path(tempfile.mkdtemp(prefix="cph_scan_", dir=str(settings.temp_base_dir)))
    return Path(tempfile.mkdtemp(prefix="cph_scan_"))


def cleanup_scan_temp_dir(path: str | Path | None) -> None:
    """Safely remove a temporary scan directory."""
    if not path:
        return
    shutil.rmtree(path, ignore_errors=True)


def extract_zip_safely(zip_bytes: bytes, dest_dir: Path) -> int:
    """Extract a zip archive safely with zip-slip, zip-bomb, symlink, and allowlist checks.

    Returns the count of extracted files.
    """
    settings = get_settings()
    if len(zip_bytes) > settings.max_upload_bytes:
        raise UploadSafetyError(
            f"Archive exceeds maximum upload size of {settings.max_upload_mb} MB."
        )

    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except zipfile.BadZipFile as exc:
        raise UploadSafetyError("Invalid or corrupted ZIP archive.") from exc

    dest_resolved = dest_dir.resolve()
    total_uncompressed = 0
    extracted_count = 0

    with zf:
        infos = zf.infolist()
        if len(infos) > settings.max_upload_files * 3:
            raise UploadSafetyError("Archive contains too many entries.")

        for info in infos:
            # Skip directories
            if info.is_dir():
                continue

            # Symlink check via Unix external attributes
            unix_mode = info.external_attr >> 16
            if unix_mode and stat.S_ISLNK(unix_mode):
                raise UploadSafetyError(f"Symlink detected in archive: {info.filename}")

            # Zip-slip check
            target_path = (dest_resolved / info.filename).resolve()
            if not str(target_path).startswith(str(dest_resolved) + os.sep):
                raise UploadSafetyError(f"Zip-slip path traversal detected: {info.filename}")

            # Zip-bomb check
            total_uncompressed += info.file_size
            if total_uncompressed > settings.max_zip_uncompressed_bytes:
                raise UploadSafetyError(
                    "Archive uncompressed size exceeds safety limit (zip-bomb protection)."
                )
            if info.compress_size > 0 and (info.file_size / info.compress_size) > 100:
                raise UploadSafetyError(
                    f"Suspicious compression ratio in archive entry: {info.filename}"
                )

            if not is_allowed_filename(info.filename):
                continue

            extracted_count += 1
            if extracted_count > settings.max_upload_files:
                raise UploadSafetyError(
                    f"Extracted file count exceeds limit of {settings.max_upload_files} files."
                )

            target_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(target_path, "wb") as dst:
                shutil.copyfileobj(src, dst)

    if extracted_count == 0:
        raise UploadSafetyError("No supported source or configuration files found in archive.")

    return extracted_count


def save_pasted_code(code: str, filename: str, dest_dir: Path) -> int:
    """Save pasted code into the temp scan directory safely."""
    settings = get_settings()
    encoded = code.encode("utf-8", errors="replace")
    if len(encoded) > settings.max_upload_bytes:
        raise UploadSafetyError("Pasted code exceeds maximum size limit.")

    safe_name = Path(filename or "pasted_code.py").name
    if not is_allowed_filename(safe_name):
        safe_name = "pasted_code.txt"

    target = (dest_dir / safe_name).resolve()
    if not str(target).startswith(str(dest_dir.resolve()) + os.sep):
        raise UploadSafetyError("Invalid filename.")

    target.write_bytes(encoded)
    return 1


async def fetch_github_repo_safely(repo_url: str, dest_dir: Path) -> int:
    """Download a public GitHub repository zipball safely without running git."""
    match = GITHUB_REPO_RE.match(repo_url.strip())
    if not match:
        raise UploadSafetyError(
            "Invalid GitHub URL. Expected https://github.com/<owner>/<repo>"
        )

    owner, repo = match.group(1), match.group(2)
    zip_url = f"https://api.github.com/repos/{owner}/{repo}/zipball"

    settings = get_settings()
    try:
        resp, _ = await safe_fetch(
            zip_url,
            max_bytes=settings.max_upload_bytes,
            timeout=20.0,
            headers={"Accept": "application/vnd.github+json"},
        )
    except Exception as exc:
        raise UploadSafetyError(f"Failed to fetch public GitHub repository: {exc}") from exc

    if resp.status_code == 404:
        raise UploadSafetyError("GitHub repository not found or is private.")
    if resp.status_code >= 400:
        raise UploadSafetyError(f"GitHub returned HTTP {resp.status_code}.")

    return extract_zip_safely(resp.content, dest_dir)
