"""Explicit user consent gate and audit logging (no raw secrets or source code)."""
from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timezone

logger = logging.getLogger("cyberpowerhouse.consent")


class ConsentError(ValueError):
    """Raised when explicit target ownership/permission consent is missing."""


def validate_and_log_consent(
    *,
    consent_given: bool,
    client_ip: str,
    mode: str,
    target_label: str,
) -> None:
    """Require explicit consent checkbox before any scan and record an audit log entry."""
    if not consent_given:
        raise ConsentError(
            "Explicit consent required: you must confirm 'I own this target or have permission to test it'."
        )

    ip_hash = hashlib.sha256((client_ip or "unknown").encode("utf-8")).hexdigest()[:12]
    logger.info(
        "CONSENT_GRANTED ts=%s ip_hash=%s mode=%s target=%s",
        datetime.now(timezone.utc).isoformat(),
        ip_hash,
        mode,
        target_label[:120],
    )
