"""Input sanitization and validation helpers."""
from pathlib import Path
from fastapi import UploadFile
from ..core.exceptions import ValidationError

_ALLOWED_EXTENSIONS = {".pcap", ".pcapng", ".csv"}


def validate_upload_file(upload: UploadFile, max_mb: int) -> None:
    """Validate file name and extension for uploaded content."""
    filename = upload.filename or ""
    suffix = Path(filename).suffix.lower()
    if suffix not in _ALLOWED_EXTENSIONS:
        raise ValidationError(f"Unsupported file type: {suffix}")
    if ".." in filename or filename.startswith("/"):
        raise ValidationError("Invalid file path in uploaded filename")
    size = upload.size or 0
    if size and size > max_mb * 1024 * 1024:
        raise ValidationError(f"File too large: {size} bytes")
