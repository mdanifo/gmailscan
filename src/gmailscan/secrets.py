"""AWS Secrets Manager token store, for unattended runs.

Needs the ``secrets`` extra (``pip install "gmailscan[secrets]"``). ``boto3``
is imported inside the functions, so importing :mod:`gmailscan` needs neither
the library nor AWS credentials.

A Lambda or scheduled container has no token file and cannot open a browser.
It calls :func:`hydrate_tokens` at startup, which writes every grant in the
secret into ``GMAILSCAN_TOKEN_DIR``; :mod:`gmailscan.auth` then works
unchanged.

The secret is a JSON object keyed by email address, each value a token
document. Keys beginning with ``_`` are metadata: ``_meta.granted_at`` is what
a token-expiry reminder reads.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

from .auth import (
    TOKEN_PREFIX,
    TOKEN_SUFFIX,
    GmailAuthRequired,
    make_token_dir,
    normalize_account,
    refuse_one_token_for_many,
    token_dir,
    write_owner_only,
)

log = logging.getLogger(__name__)

__all__ = [
    "DEFAULT_SECRET_NAME",
    "META_KEY",
    "hydrate_tokens",
    "push_tokens",
    "read_meta",
]

DEFAULT_SECRET_NAME = "gmail-tokens"

#: The metadata key. Holds ``granted_at`` for expiry reminders.
META_KEY = "_meta"


def _client(region: str | None = None) -> Any:
    try:
        import boto3
    except ImportError as exc:  # pragma: no cover - exercised by the extras test
        raise GmailAuthRequired(
            'The AWS token store needs the secrets extra: pip install "gmailscan[secrets]"'
        ) from exc
    return boto3.client("secretsmanager", region_name=region or os.getenv("AWS_REGION"))


def _read_secret(secret_name: str, region: str | None) -> dict[str, Any]:
    client = _client(region)
    try:
        response = client.get_secret_value(SecretId=secret_name)
    except Exception as exc:  # ResourceNotFoundException and friends
        raise GmailAuthRequired(
            f"Could not read the '{secret_name}' secret ({exc}). Populate it with "
            "gmailscan-auth --push after authorizing each account."
        ) from exc
    try:
        parsed = json.loads(response.get("SecretString") or "{}")
    except ValueError as exc:
        raise GmailAuthRequired(f"'{secret_name}' is not valid JSON ({exc}).") from exc
    return parsed if isinstance(parsed, dict) else {}


def hydrate_tokens(
    *, secret_name: str = DEFAULT_SECRET_NAME, region: str | None = None
) -> list[str]:
    """Write every token in the secret into the token directory.

    Returns the accounts written. Raises :class:`GmailAuthRequired` when the
    secret is missing, empty or metadata-only, so an unattended run fails
    instead of sweeping nothing.
    """
    tokens = _read_secret(secret_name, region)
    if not tokens:
        raise GmailAuthRequired(f"'{secret_name}' is empty; nothing to hydrate.")

    directory = token_dir()
    make_token_dir(directory)

    written: list[str] = []
    for key, payload in tokens.items():
        if key.startswith("_") or not isinstance(payload, dict):
            continue
        # The key becomes a file name. One like "../x" must not write
        # outside the token directory, whoever edited the secret.
        try:
            account = normalize_account(key)
        except ValueError:
            log.warning("skipping secret key %r: not a mailbox address", key[:80])
            continue
        write_owner_only(directory / f"{TOKEN_PREFIX}{account}{TOKEN_SUFFIX}", json.dumps(payload))
        written.append(account)

    if not written:
        raise GmailAuthRequired(
            f"'{secret_name}' has no account tokens, only metadata or unusable keys. "
            "Re-run gmailscan-auth --push."
        )
    return sorted(written)


def push_tokens(
    accounts: list[str] | None = None,
    *,
    secret_name: str = DEFAULT_SECRET_NAME,
    region: str | None = None,
    granted_at: str | None = None,
) -> list[str]:
    """Upload local token files into the secret.

    Merges into what is already there: pushing one account leaves the other
    accounts' grants in place.
    """
    from .auth import authorized_accounts, token_path

    wanted = [a.strip().lower() for a in (accounts or authorized_accounts()) if a.strip()]
    if not wanted:
        raise GmailAuthRequired("No local Gmail tokens to push.")
    # GMAILSCAN_TOKEN names one file: pushed under several accounts it would
    # store one mailbox's grant as every other's.
    refuse_one_token_for_many(wanted)

    try:
        existing = _read_secret(secret_name, region)
    except GmailAuthRequired:
        existing = {}  # first push creates it

    pushed: list[str] = []
    for account in wanted:
        path = token_path(account)
        if not path.exists():
            continue
        existing[account] = json.loads(path.read_text(encoding="utf-8"))
        pushed.append(account)

    if not pushed:
        raise GmailAuthRequired("None of the requested accounts has a local token file.")

    meta = existing.get(META_KEY)
    meta = dict(meta) if isinstance(meta, dict) else {}
    if granted_at:
        meta["granted_at"] = granted_at
    if meta:
        existing[META_KEY] = meta

    client = _client(region)
    body = json.dumps(existing)
    try:
        client.put_secret_value(SecretId=secret_name, SecretString=body)
    except Exception as exc:
        # Create only when the put says the secret does not exist. Any other
        # error (AccessDenied, say) is the real problem and is raised as is.
        if not _is_not_found(exc):
            raise
        client.create_secret(Name=secret_name, SecretString=body)
    return sorted(pushed)


def _is_not_found(exc: Exception) -> bool:
    """botocore puts the error code in ``response``; fall back to the message."""
    response = getattr(exc, "response", None)
    code = response.get("Error", {}).get("Code", "") if isinstance(response, dict) else ""
    return "ResourceNotFound" in code or "ResourceNotFound" in str(exc)


def read_meta(
    *, secret_name: str = DEFAULT_SECRET_NAME, region: str | None = None
) -> dict[str, Any]:
    """The ``_meta`` object from the secret, or ``{}`` when absent or unreadable.

    Never raises: a missing reminder timestamp should not take down the run.
    """
    try:
        tokens = _read_secret(secret_name, region)
    except GmailAuthRequired:
        return {}
    meta = tokens.get(META_KEY)
    return dict(meta) if isinstance(meta, dict) else {}


def token_documents() -> dict[str, Path]:
    """Local token files by account: what :func:`push_tokens` would upload."""
    from .auth import authorized_accounts, token_path

    return {a: token_path(a) for a in authorized_accounts() if token_path(a).exists()}
