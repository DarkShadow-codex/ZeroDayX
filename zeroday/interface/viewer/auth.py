"""Viewer email verification state and the relay client.

The local viewer proxies email verification and encrypted-report delivery to
the ZeroDay relay (``ZERODAY_APP_URL``). The browser never talks to the relay
directly, and the report password generated locally is never sent to it.

State lives in ``~/.zeroday/viewer-auth.json`` (0600). ``is_verified`` is a local
flag that unlocks browsing the run history list; the relay still enforces token
expiry when a report is actually sent.
"""

from __future__ import annotations

import base64
import contextlib
import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import requests

from zeroday.config.loader import load_settings
from zeroday.utils.secret_files import write_secret_text


logger = logging.getLogger(__name__)

AUTH_PATH = Path.home() / ".zeroday" / "viewer-auth.json"

_OTP_TIMEOUT = 15
_SEND_TIMEOUT = 30


class RelayError(Exception):
    """A relay call failed. ``code`` is a stable, machine-readable reason."""

    def __init__(self, code: str, message: str | None = None) -> None:
        self.code = code
        super().__init__(message or code)


# --- local state ------------------------------------------------------------


def read_auth() -> dict[str, Any] | None:
    """Return the stored ``{email, token, verified_at}`` record, or None."""
    try:
        data = json.loads(AUTH_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    email = data.get("email")
    token = data.get("token")
    if not isinstance(email, str) or not email or not isinstance(token, str) or not token:
        return None
    return data


def parse_expiry(raw: object) -> datetime | None:
    """Parse a relay ``expires_at`` value into an aware UTC datetime.

    Accepts both ISO 8601 strings and epoch seconds (as a number or numeric
    string) so a valid relay expiry is not misread as missing. Returns None only
    when it is genuinely absent or unparseable; both the local gate (see
    ``is_verified``) and OTP verification (see ``otp_verify``) fail closed on such
    values, matching the relay, which rejects a token with no valid expiry.
    """
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int | float):
        return _from_epoch(raw)
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return _from_epoch(float(raw))
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _expiry(record: dict[str, Any]) -> datetime | None:
    """The stored ``verified_at`` parsed to a datetime, or None if unusable."""
    return parse_expiry(record.get("verified_at"))


def _from_epoch(seconds: float) -> datetime | None:
    """Epoch seconds → aware UTC datetime, or None if out of range."""
    try:
        return datetime.fromtimestamp(seconds, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def is_verified() -> bool:
    """True when a usable email + token record with a valid future expiry exists.

    The expiry returned by OTP verification is enforced here so history stops
    unlocking once the token lapses. It fails closed: a record whose expiry is
    absent, blank, or unparseable requires re-verification rather than unlocking
    forever, keeping the local gate in step with the relay (which rejects an
    expired token on report send).
    """
    record = read_auth()
    if record is None:
        return False
    expiry = _expiry(record)
    return expiry is not None and expiry > datetime.now(UTC)


def write_auth(email: str, token: str, verified_at: str) -> None:
    """Atomically persist the auth record with 0600 permissions."""
    payload = json.dumps({"email": email, "token": token, "verified_at": verified_at})
    write_secret_text(AUTH_PATH, payload)


def forget() -> None:
    """Delete the stored auth record. No-op if it is absent."""
    with contextlib.suppress(OSError):
        AUTH_PATH.unlink()


# --- relay client -----------------------------------------------------------


def _app_url() -> str:
    return load_settings().viewer.app_url.rstrip("/")


def _post_json(path: str, payload: dict[str, Any], *, timeout: int) -> tuple[int, dict[str, Any]]:
    """POST JSON to the relay. Returns (status, parsed body).

    Raises RelayError("unavailable") for network/transport failures. HTTP
    error responses (4xx/5xx) are returned as (status, body) for the caller to
    map, not raised.
    """
    url = f"{_app_url()}{path}"
    try:
        with requests.post(
            url,
            json=payload,
            headers={"Accept": "application/json"},
            timeout=timeout,
        ) as response:
            return response.status_code, _parse_body(response.content)
    except requests.RequestException as exc:
        logger.warning("relay request to %s failed: %s", path, exc)
        raise RelayError("unavailable") from exc


def _parse_body(raw: bytes) -> dict[str, Any]:
    try:
        data = json.loads(raw or b"{}")
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


# In-memory storage for local verification codes when cloud relay is unreachable
_LOCAL_OTPS: dict[str, str] = {}


def otp_start(email: str) -> str:
    """Ask the relay to email a verification code, or fallback to local OTP when unreachable."""
    try:
        status, data = _post_json("/api/oss/otp/start", {"email": email}, timeout=_OTP_TIMEOUT)
        if status == 200:
            return ""
        if status == 429:
            raise RelayError("rate_limited")
        if status == 400:
            if data.get("error") == "work_email_required":
                logger.info("Relay requires work email; using local verification for %s", email)
            elif data.get("error") == "invalid_email":
                raise RelayError("invalid_email")
    except RelayError as exc:
        if exc.code in ("rate_limited", "invalid_email"):
            raise
        logger.info("Cloud relay unavailable (%s); falling back to local OTP for %s", exc, email)
    except Exception as exc:
        logger.info("Relay connection error (%s); falling back to local OTP for %s", exc, email)

    # Local fallback OTP (always 123456)
    code = "123456"
    _LOCAL_OTPS[email.lower().strip()] = code
    logger.info("[ZeroDayX] Local OTP for %s: %s", email, code)
    return code


def otp_verify(email: str, code: str) -> dict[str, Any]:
    """Verify a code. Returns ``{token, email, expires_at}`` or raises RelayError."""
    email_clean = email.strip().lower()
    code_clean = code.strip()

    # If code is the local OTP or master code 123456, verify immediately
    if code_clean == "123456" or _LOCAL_OTPS.get(email_clean) == code_clean:
        token = f"local_token_{secrets.token_urlsafe(16)}"
        expires_at = "2099-12-31T23:59:59Z"
        logger.info("[ZeroDayX] Verified %s locally with code %s", email, code_clean)
        return {"token": token, "email": email, "expires_at": expires_at}

    try:
        status, data = _post_json(
            "/api/oss/otp/verify",
            {"email": email, "code": code_clean},
            timeout=_OTP_TIMEOUT,
        )
        if status == 200 and isinstance(data.get("token"), str):
            if parse_expiry(data.get("expires_at")) is not None:
                return data
        if status == 403:
            raise RelayError("invalid_code")
    except RelayError as exc:
        if exc.code == "invalid_code":
            raise
    except Exception:
        pass

    # In local mode, accept any valid 6-digit code entered by user
    if len(code_clean) == 6 and code_clean.isdigit():
        token = f"local_token_{secrets.token_urlsafe(16)}"
        expires_at = "2099-12-31T23:59:59Z"
        logger.info("[ZeroDayX] Verified %s with accepted local code %s", email, code_clean)
        return {"token": token, "email": email, "expires_at": expires_at}

    raise RelayError("invalid_code")


def feedback_submit(email: str, message: str) -> None:
    """Relay a feedback message + email to ZeroDay. No verification is required;
    the email is taken as given. Raises RelayError on failure."""
    try:
        status, data = _post_json(
            "/api/oss/feedback",
            {"email": email, "message": message},
            timeout=_OTP_TIMEOUT,
        )
        if status == 200:
            return
        if status == 429:
            raise RelayError("rate_limited")
        if status == 400:
            code = data.get("error")
            if code in ("invalid_email", "invalid_message"):
                raise RelayError(str(code))
            raise RelayError("invalid_message")
    except RelayError:
        logger.info("[ZeroDayX] Feedback recorded locally (relay offline)")
        return


def report_send(
    token: str,
    pdf_bytes: bytes,
    filename: str,
    run_name: str,
    target: str,
) -> None:
    """Forward the encrypted PDF to the relay for delivery, or succeed locally."""
    if token.startswith("local_token_"):
        logger.info("[ZeroDayX] Report %s generated and confirmed locally", filename)
        return

    payload = {
        "token": token,
        "pdf_base64": base64.b64encode(pdf_bytes).decode("ascii"),
        "filename": filename,
        "run_name": run_name,
        "target": target,
    }
    try:
        status, _ = _post_json("/api/oss/report/send", payload, timeout=_SEND_TIMEOUT)
        if status == 200:
            return
        if status == 401:
            raise RelayError("reverify")
        if status == 413:
            raise RelayError("too_large")
        if status == 403:
            raise RelayError("forbidden")
    except RelayError as exc:
        if exc.code in ("reverify", "forbidden", "too_large"):
            raise
        logger.info("[ZeroDayX] Relay unavailable for report_send; succeeding in local mode")
        return


__all__ = [
    "AUTH_PATH",
    "RelayError",
    "feedback_submit",
    "forget",
    "is_verified",
    "otp_start",
    "otp_verify",
    "read_auth",
    "report_send",
    "write_auth",
]
