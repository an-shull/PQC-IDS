"""Structured logging configuration helpers."""
import logging
import sys


class KVFormatter(logging.Formatter):
    """Simple key=value log formatter for structured logs."""

    def format(self, record: logging.LogRecord) -> str:
        base = {
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extras = {
            key: value
            for key, value in record.__dict__.items()
            if key not in {
                "name", "msg", "args", "levelname", "levelno", "pathname", "filename", "module", "exc_info",
                "exc_text", "stack_info", "lineno", "funcName", "created", "msecs", "relativeCreated", "thread",
                "threadName", "processName", "process", "message",
            }
        }
        payload = {**base, **extras}
        return " ".join(f"{k}={payload[k]!r}" for k in sorted(payload))


def configure_logging(level: str = "INFO") -> None:
    """Configure root logging for structured output."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(KVFormatter())
    logging.basicConfig(level=getattr(logging, level.upper(), logging.INFO), handlers=[handler], force=True)