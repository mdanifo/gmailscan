"""``gmailscan-auth``: authorize a mailbox, and check the ones already granted.

    gmailscan-auth --status                      # what is authorized, and does it still work?
    gmailscan-auth --account you@gmail.com --manual --client-secret-file ~/client.json
    gmailscan-auth --push --secret-name <name>   # copy local tokens into AWS

``--status`` refreshes each token to find out whether the grant still works.
It grants nothing.

On a headless box use ``--manual``: the browser's redirect fails to load, but
the address bar still carries ``?code=...``, and pasting that URL back
completes the exchange. It has to go into the same process, because the PKCE
verifier lives on the flow object and is not sent to Google.

The grant is ``gmail.readonly``. It cannot send, modify, label or delete mail.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .auth import (
    SCOPES,
    SETUP_HINT,
    GmailAuthRequired,
    authorized_accounts,
    health_detail,
    make_token_dir,
    normalize_account,
    persist_token,
    token_dir,
    token_path,
)

GRANTED_SUFFIX = ".granted"

# Scopes Google may add to a grant that give no access to mail.
_HARMLESS_SCOPES = frozenset(
    {
        "openid",
        "email",
        "profile",
        "https://www.googleapis.com/auth/userinfo.email",
        "https://www.googleapis.com/auth/userinfo.profile",
    }
)


def _granted_marker(path: Path) -> Path:
    """Sidecar recording when a grant was made.

    The token's mtime will not do: ``persist_token`` rewrites the file on every
    access-token refresh. Nor will a key inside the token JSON:
    ``Credentials.to_json()`` drops keys it does not know on the first refresh.
    """
    return path.with_suffix(path.suffix + GRANTED_SUFFIX)


def _record_grant(path: Path) -> None:
    # A read-only store is not a reason to fail a consent that worked.
    with contextlib.suppress(OSError):
        _granted_marker(path).write_text(datetime.now(timezone.utc).isoformat(), encoding="utf-8")


def _granted_age(path: Path) -> str:
    """How old this grant is, from the sidecar.

    The credential's ``expiry`` is the access token's, an hour out and renewed
    on use, so it says nothing about the grant. What lapses is the refresh
    token: 7 days after consent while the consent screen is in Testing, and
    only on revocation once the app is published. The age is the number to
    watch.
    """
    marker = _granted_marker(path)
    try:
        minted = datetime.fromisoformat(marker.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return "granted date unknown (no .granted marker)"
    days = (datetime.now(timezone.utc) - minted).days
    note = "   <-- outlived Testing's 7 days" if days >= 7 else ""
    return f"granted {days}d ago ({minted:%Y-%m-%d}){note}"


def _status() -> int:
    """Report every authorized mailbox and whether its grant still works.

    The verdict is :func:`gmailscan.auth.health_detail`'s, the same one a
    consumer's status screen gets. Exit status is non-zero unless every grant
    is ok.
    """
    accounts = authorized_accounts()
    print(f"token directory: {token_dir()}")
    if not accounts:
        print("\nNo Gmail account is authorized here.")
        print(SETUP_HINT)
        return 1

    print()
    dead = 0
    unhealthy = 0
    for account in accounts:
        path = token_path(account)
        state, detail = health_detail(account, path=path)
        note = _granted_age(path) if state == "ok" else detail[:80]
        print(f"  {account:28} {state.upper():11} {note}")
        if state != "ok":
            unhealthy += 1
        if state in ("revoked", "expired", "missing"):
            dead += 1

    if dead:
        print(f"\n{dead} account(s) need re-authorizing.")
        print(SETUP_HINT)
    return 1 if unhealthy else 0


def _status_json() -> int:
    """``--status --json``: the same report as a document, health included."""
    accounts = authorized_accounts()
    report = {
        account: {
            "state": state,
            "detail": detail,
            "granted": _granted_age(token_path(account)),
        }
        for account in accounts
        for state, detail in [health_detail(account, path=token_path(account))]
    }
    print(
        json.dumps(
            {"token_dir": str(token_dir()), "accounts": accounts, "health": report},
            indent=2,
        )
    )
    return 0 if accounts and all(h["state"] == "ok" for h in report.values()) else 1


def _manual_consent(flow: Any, port: int) -> Any:
    """Consent without a local redirect server, for a headless box."""
    # The redirect is plain http on loopback; oauthlib refuses that by default.
    os.environ.setdefault("OAUTHLIB_INSECURE_TRANSPORT", "1")
    # Google may return a broader scope set than requested; without this
    # oauthlib refuses the token for it.
    os.environ.setdefault("OAUTHLIB_RELAX_TOKEN_SCOPE", "1")

    flow.redirect_uri = f"http://localhost:{port}/"
    url, _ = flow.authorization_url(prompt="consent", access_type="offline")
    print("\nOpen this in a browser signed in as the account being authorized:\n")
    print(f"  {url}\n")
    print("The page it redirects to will fail to load. That is expected.")
    redirected = input("Paste the full localhost URL from the address bar: ").strip()
    flow.fetch_token(authorization_response=redirected)
    return flow.credentials


def _authorize(account: str, args: argparse.Namespace) -> int:
    path = token_path(account)
    if path.exists() and not args.force:
        print(f"{account} already has a token at {path}.")
        print("Check it with --status, or re-consent with --force.")
        return 0

    if not args.client_secret_file:
        print(
            "No token yet, so the OAuth client JSON is needed:\n"
            "  gmailscan-auth --account "
            f"{account} --client-secret-file ~/client.json\n\n"
            "One-time Google Cloud setup:\n"
            "  1. https://console.cloud.google.com: create a project.\n"
            "  2. Enable the Gmail API.\n"
            "  3. OAuth consent screen: External, then PUBLISH THE APP TO PRODUCTION.\n"
            "     Left in Testing, Google expires refresh tokens after 7 days and the\n"
            "     grant dies a week later. Adding a test user does not prevent this.\n"
            "  4. Credentials > OAuth client ID > Desktop app. Download the JSON.",
            file=sys.stderr,
        )
        return 2

    try:
        from google_auth_oauthlib.flow import InstalledAppFlow
    except ImportError:
        print(
            'The consent flow needs the auth extra: pip install "gmailscan[auth]"',
            file=sys.stderr,
        )
        return 2

    flow = InstalledAppFlow.from_client_secrets_file(args.client_secret_file, list(SCOPES))
    creds = (
        _manual_consent(flow, args.port)
        if args.manual
        else flow.run_local_server(port=args.port, prompt="consent", access_type="offline")
    )

    extra = _extra_scopes(creds)
    if extra:
        # OAUTHLIB_RELAX_TOKEN_SCOPE lets oauthlib accept a broader grant than
        # was asked for. Saving it would leave a token that can do more than
        # read, under a library that promises read-only.
        print(
            "\nGoogle granted more than read-only access, so the token was not saved:\n"
            f"  {', '.join(sorted(extra))}\n"
            "Remove this app's access at https://myaccount.google.com/permissions,\n"
            "then re-run with --force.",
            file=sys.stderr,
        )
        return 1

    if not getattr(creds, "refresh_token", None):
        print(
            "\nGoogle returned no refresh token, so this grant dies in an hour.\n"
            "Re-run with --force (the consent prompt only returns one on first grant).",
            file=sys.stderr,
        )
        return 1

    make_token_dir(path.parent)
    persist_token(path, creds.to_json())
    _record_grant(path)
    print(f"\nAuthorized {account}; token written to {path}")
    # The push is the step that gets forgotten after a re-consent.
    print(
        "If a Lambda or scheduled container uses this grant, push it too:\n"
        f"  gmailscan-auth --push --account {account} --secret-name <its secret>"
    )
    return 0


def _extra_scopes(creds: Any) -> set[str]:
    """Scopes on a fresh grant beyond read-only mail and sign-in identity."""
    granted = getattr(creds, "granted_scopes", None) or getattr(creds, "scopes", None) or []
    if isinstance(granted, str):
        granted = granted.split()
    return set(granted) - set(SCOPES) - _HARMLESS_SCOPES


def _push(args: argparse.Namespace) -> int:
    # gmailscan.secrets imports boto3 lazily; a missing boto3 arrives as
    # GmailAuthRequired below, with the install command in the message.
    from .secrets import push_tokens

    try:
        pushed = push_tokens(
            [args.account] if args.account else None,
            secret_name=args.secret_name,
            region=args.region,
            granted_at=datetime.now(timezone.utc).isoformat(),
        )
    except GmailAuthRequired as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"Pushed to '{args.secret_name}': {', '.join(pushed)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gmailscan-auth", description="Authorize and inspect read-only Gmail grants."
    )
    parser.add_argument("--account", help="Gmail address to authorize")
    parser.add_argument(
        "--status", action="store_true", help="Report every authorized mailbox and its health"
    )
    parser.add_argument("--client-secret-file", help="OAuth client JSON from Google Cloud")
    parser.add_argument(
        "--manual",
        action="store_true",
        help="Headless consent: paste the redirect URL back instead of running a listener",
    )
    parser.add_argument("--port", type=int, default=8765, help="Loopback redirect port")
    parser.add_argument(
        "--force", action="store_true", help="Re-consent even if a token already exists"
    )
    parser.add_argument(
        "--push", action="store_true", help="Copy local tokens into AWS Secrets Manager"
    )
    parser.add_argument(
        "--secret-name",
        help="Secrets Manager secret to write (required with --push)",
    )
    parser.add_argument("--region", help="AWS region for --push")
    parser.add_argument("--json", action="store_true", help="Machine-readable --status output")
    args = parser.parse_args(argv)

    if args.push:
        if not args.secret_name:
            parser.error("--push needs --secret-name: name the secret the deployment reads")
        return _push(args)
    if args.status or not args.account:
        return _status_json() if args.json else _status()
    try:
        account = normalize_account(args.account)
    except ValueError as exc:
        parser.error(str(exc))
    return _authorize(account, args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
