from __future__ import annotations

import logging
import sys

from flaskproof.contracts.protocols import Redactor


class _RedactingFilter(logging.Filter):
    def __init__(self, redactor: Redactor) -> None:
        super().__init__()
        self._redactor = redactor

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        record.msg = self._redactor.redact_text(message)
        record.args = ()
        return True


def get_logger(name: str, redactor: Redactor) -> logging.Logger:
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.handlers.clear()
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    handler.addFilter(_RedactingFilter(redactor))
    logger.addHandler(handler)
    return logger


def emit(text: str) -> None:
    sys.stdout.write(f"{text}\n")
    sys.stdout.flush()
