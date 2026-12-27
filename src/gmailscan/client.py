"""Search and decode Gmail messages.

Auth lives in :mod:`gmailscan.auth`. Nothing here knows about recruiters,
shipments or purchases; parsing stays in the project that cares.

:func:`clients` builds one :class:`GmailClient` per authorized mailbox. A
project that wants a single mailbox passes ``accounts=[...]`` or sets
``GMAILSCAN_ACCOUNTS``. A message present in two mailboxes is reported twice;
deduplication is the caller's.
"""

from __future__ import annotations

import base64
import codecs
import logging
from collections.abc import Callable, Container, Iterator
from dataclasses import dataclass
from datetime import date, datetime, timezone
from email.message import Message
from pathlib import Path
from typing import Any

from .auth import (
    SETUP_HINT,
    GmailAuthRequired,
    GmailUnavailable,
    Health,
    authorized_accounts,
    health,
    load_credentials,
    refuse_one_token_for_many,
)

log = logging.getLogger(__name__)

__all__ = [
    "EmailMessage",
    "GmailClient",
    "MessageRef",
    "clients",
    "decode_message",
]


@dataclass(frozen=True)
class EmailMessage:
    """One decoded Gmail message.

    There is no ``body`` property. Callers say which part they want:
    :attr:`text_first` for recruiter prose, :attr:`html_first` for order
    tables. Each falls back to the other part.
    """

    # Four required fields. The rest default so a hand-built fixture names
    # only what it uses. Field order is part of the API (positional callers).
    id: str
    subject: str
    sender: str
    date: str  # the Date header, e.g. "Mon, 24 Aug 2026 10:02:11 -0400"
    text: str | None = None
    html: str | None = None
    threadId: str = ""
    to: str = ""  # for sent mail, the other party
    account: str = ""  # which mailbox this came from
    # Gmail's receipt time (internalDate), UTC. Sort and window on this; the
    # Date header is whatever the sender's machine wrote.
    received: datetime | None = None

    @property
    def text_first(self) -> str:
        """Plain text if present, else HTML, else empty.

        A plain-text part holding only whitespace counts as absent: some
        senders put a lone newline there and the real message in the HTML.
        """
        return _substantive(self.text) or _substantive(self.html) or ""

    @property
    def html_first(self) -> str:
        """HTML if present, else plain text, else empty.

        A whitespace-only part counts as absent, as for :attr:`text_first`.
        """
        return _substantive(self.html) or _substantive(self.text) or ""


def _substantive(body: str | None) -> str | None:
    """``body`` unless it is ``None`` or whitespace only."""
    return body if body and body.strip() else None


@dataclass(frozen=True)
class MessageRef:
    """A message as ``messages.list`` returns it: id and thread id only.

    Listing costs 5 quota units per call for up to 500 of these; reading a
    message costs 20.
    """

    id: str
    threadId: str  # noqa: N815 - Gmail's own field name, as on EmailMessage


@dataclass
class _Walk:
    """What :meth:`GmailClient._refs` knows about ids it has not yielded."""

    more: bool = False


class GmailClient:
    """Thin wrapper over the Gmail API v1 ``users.messages`` surface, one account."""

    def __init__(
        self,
        account: str,
        *,
        credentials: Any = None,
        service: Any = None,
    ) -> None:
        self.account = account.strip().lower()
        #: Whether the last :meth:`search` or :meth:`list_ids` on this client
        #: stopped at its ``limit`` while more messages matched. Set when the
        #: call finishes; a search abandoned part-way leaves it ``False``.
        self.truncated = False
        self._credentials = credentials
        # Built lazily; tests inject a fake, and construction touches nothing.
        self._service = service

        # One line in the consumer's own log says which release it is running.
        from . import __version__

        log.info("gmailscan %s reading %s", __version__, self.account)

    def token_file(self) -> Path:
        """Where this client's token lives.

        Override it in a subclass to keep honouring a token setting that
        predates gmailscan; :attr:`service` and :meth:`health` both read the
        file it returns.
        """
        from .auth import token_path

        return token_path(self.account)

    def health(self) -> Health:
        """:func:`gmailscan.auth.health` for this mailbox, via :meth:`token_file`."""
        return health(self.account, path=self.token_file())

    @property
    def service(self) -> Any:
        if self._service is None:
            try:
                from googleapiclient.discovery import build
            except ImportError as exc:  # pragma: no cover - exercised by the import guard test
                raise GmailUnavailable(
                    "google-api-python-client is not installed; install gmailscan's dependencies."
                ) from exc

            creds = self._credentials or load_credentials(self.account, path=self.token_file())
            self._service = build("gmail", "v1", credentials=creds, cache_discovery=False)
        return self._service

    def list_ids(
        self,
        query: str,
        *,
        after: date | None = None,
        before: date | None = None,
        limit: int = 500,
    ) -> list[MessageRef]:
        """The ids of every message matching a query, none of them read.

        5 quota units per call for up to 500 ids, against 20 to read one
        message. List, drop the ids already processed, then
        :meth:`get_message` the rest. The ``threadId`` on each ref also says
        which threads had mail in the window.

        ``limit`` is a hard stop. Stopping at it with more ids matching logs
        a warning and sets :attr:`truncated`.
        """
        self.truncated = False
        walk = _Walk()
        refs: list[MessageRef] = []
        for ref in self._refs(
            _windowed(query, after, before), lambda: min(500, limit - len(refs)), walk
        ):
            refs.append(ref)
            if len(refs) >= limit:
                break
        self._note_limit("list_ids", walk.more, limit, after, before)
        return refs

    def get_message(self, message_id: str, *, headers_only: bool = False) -> EmailMessage:
        """One message by id, decoded."""
        return decode_message(self._read(message_id, headers_only), account=self.account)

    def search(
        self,
        query: str,
        *,
        after: date | None = None,
        before: date | None = None,
        limit: int = 200,
        headers_only: bool = False,
        skip_ids: Container[str] | None = None,
    ) -> Iterator[EmailMessage]:
        """Yield decoded messages matching a Gmail search query.

        ``after`` and ``before`` become Gmail's own date operators, so the
        window is applied server-side; both are exclusive, in the mailbox's
        time zone. ``limit`` is a hard stop per call, since a first sweep would
        otherwise walk years of history. Stopping at it with more messages
        matching logs a warning and sets :attr:`truncated`; the warning
        carries the limit and the window, never the query or the mailbox.

        ``skip_ids`` holds ids already processed: they are listed but not read,
        and do not count toward ``limit``. Any container works, including one
        whose ``__contains__`` asks a database.

        ``headers_only`` fetches ``format=metadata`` (From, To, Subject, Date)
        and leaves ``text`` and ``html`` as ``None``. It saves bandwidth, not
        quota: Gmail charges a metadata get the same 20 units as a full one.
        """
        self.truncated = False
        query = _windowed(query, after, before)
        fetched = 0
        skipped = 0
        walk = _Walk()

        # Without skip_ids, list only as many ids as will be read. With it, how
        # many of a page are new is unknown, so take full pages; a list call
        # costs the same 5 units for one id or 500.
        def page_size() -> int:
            return 500 if skip_ids is not None else min(500, limit - fetched)

        for ref in self._refs(query, page_size, walk):
            if fetched >= limit:
                # Another id came back past the limit. With skip_ids it may
                # be one already processed; listing on to find out could
                # walk years of them, so this counts as more matching.
                walk.more = True
                break
            if skip_ids is not None and ref.id in skip_ids:
                skipped += 1
                continue
            fetched += 1
            yield decode_message(self._read(ref.id, headers_only), account=self.account)
        if skip_ids is not None:
            log.debug("search %r: read %d, skipped %d already seen", query, fetched, skipped)
        self._note_limit("search", walk.more, limit, after, before)

    def _note_limit(
        self, call: str, more: bool, limit: int, after: date | None, before: date | None
    ) -> None:
        """Record and log a call that stopped at its limit with more matching.

        The log names the limit and the window only: a query can carry a
        person's name or address, and the mailbox is the caller's to log.
        """
        self.truncated = more
        if more:
            log.warning(
                "gmailscan %s stopped at its limit of %d with more messages matching "
                "(after=%s, before=%s); pass a larger limit or a narrower window",
                call,
                limit,
                after,
                before,
            )

    def _refs(
        self, query: str, page_size: Callable[[], int], walk: _Walk | None = None
    ) -> Iterator[MessageRef]:
        """Walk messages.list one page per call, through the backoff.

        ``page_size`` is asked before each call; the walk stops when it returns
        zero or Gmail has no next page. ``walk.more`` says, at each yield and
        at the end, whether anything matches beyond what has been yielded.
        """
        walk = walk or _Walk()
        messages = self.service.users().messages()
        page_token: str | None = None
        while (size := page_size()) > 0:
            response = _with_backoff(
                messages.list(userId="me", q=query, pageToken=page_token, maxResults=size)
            )
            stubs = response.get("messages", [])
            page_token = response.get("nextPageToken")
            for index, stub in enumerate(stubs):
                walk.more = bool(page_token) or index < len(stubs) - 1
                yield MessageRef(id=str(stub["id"]), threadId=str(stub.get("threadId", "")))
            if not page_token:
                walk.more = False
                return
        # page_size() reached zero with a next page still on offer.
        walk.more = page_token is not None

    def _read(self, message_id: str, headers_only: bool) -> dict[str, Any]:
        """One messages.get, through the backoff, in the format asked for."""
        messages = self.service.users().messages()
        if headers_only:
            request = messages.get(
                userId="me",
                id=message_id,
                format="metadata",
                metadataHeaders=["From", "To", "Subject", "Date"],
            )
        else:
            request = messages.get(userId="me", id=message_id, format="full")
        payload: dict[str, Any] = _with_backoff(request)
        if not headers_only:
            self._fetch_external_bodies(payload)
        return payload

    def _fetch_external_bodies(self, payload: dict[str, Any]) -> None:
        """Download body parts Gmail sent by reference, in place.

        For a large part, ``format=full`` can carry ``body.attachmentId`` and
        no ``body.data``; the content needs a ``messages.attachments.get``.
        Only the parts :func:`decode_message` would keep are fetched (the
        first text/plain and text/html that are not file attachments), so a
        message with neither costs nothing extra.

        A part Gmail refuses for reasons of its own (404, 400 and other
        client errors besides 401, 403 and 429) is logged and left out, so
        that body stays ``None`` as it did before these were fetched: one
        bad message must not fail a sweep that lists it on every run. An
        auth failure (401, 403) or a rate limit that outlasted the backoff
        is raised, since every later read would fail the same way.
        """
        from googleapiclient.errors import HttpError

        message_id = str(payload.get("id", ""))
        for part in _body_parts(payload.get("payload") or {}, by_reference=True).values():
            body = part.get("body") or {}
            if body.get("data") or not body.get("attachmentId") or not message_id:
                continue
            try:
                response = _with_backoff(
                    self.service.users()
                    .messages()
                    .attachments()
                    .get(userId="me", messageId=message_id, id=body["attachmentId"])
                )
            except HttpError as exc:
                status = getattr(exc.resp, "status", None)
                if not isinstance(status, int) or not 400 <= status < 500:
                    raise
                if status in (401, 403, 429):
                    raise
                log.warning(
                    "could not download a %s body of message %s (HTTP %s); leaving it out",
                    part.get("mimeType"),
                    message_id,
                    status,
                )
                continue
            part["body"] = {**body, "data": response.get("data", "")}

    def get_thread(self, thread_id: str, *, include_drafts: bool = False) -> list[EmailMessage]:
        """Every message in a thread, oldest first as Gmail returns them.

        Gmail's ``threads.get`` includes unsent ``DRAFT`` messages in the thread
        payload (including discarded drafts labelled ``DRAFT`` and ``TRASH``).
        They are skipped by default so a saved draft is not mistaken for a sent
        message; pass ``include_drafts=True`` to include them.
        """
        if not thread_id:
            return []
        payload = _with_backoff(
            self.service.users().threads().get(userId="me", id=thread_id, format="full")
        )
        kept = [
            message
            for message in payload.get("messages") or []
            if include_drafts or "DRAFT" not in (message.get("labelIds") or ())
        ]
        for message in kept:
            self._fetch_external_bodies(message)
        return [decode_message(message, account=self.account) for message in kept]

    def raw(self, message_id: str) -> bytes:
        """The full RFC 822 message, for dumping a fixture or debugging a parse."""
        response = _with_backoff(
            self.service.users().messages().get(userId="me", id=message_id, format="raw")
        )
        return _b64decode(str(response["raw"]))


def _with_backoff(request: Any, *, attempts: int = 9) -> Any:
    """Execute a Gmail request, waiting out the per-minute quota.

    Gmail meters quota per user per minute, so the schedule has to be able to
    outlast a full minute: nine attempts with full jitter, each wait capped at
    90 s, and Google's ``Retry-After`` used when present (clamped to 120 s).
    Only rate limits (429, and the 403 that says ``rateLimit`` or
    ``quotaExceeded``) and 5xx responses are retried. Anything else, including
    the 403 for a revoked grant or the wrong scope, is raised at once.
    """
    import random
    import time

    from googleapiclient.errors import HttpError

    for attempt in range(attempts):
        try:
            return request.execute()
        except HttpError as exc:
            status = getattr(exc.resp, "status", None)
            detail = str(exc)
            transient = status in (429, 500, 502, 503, 504) or (
                status == 403 and ("rateLimit" in detail or "quotaExceeded" in detail)
            )
            if not transient or attempt == attempts - 1:
                raise

            # Prefer Google's own Retry-After, clamped so a bad header cannot
            # stall the run.
            retry_after = None
            try:
                raw = exc.resp.get("retry-after") if hasattr(exc.resp, "get") else None
                retry_after = min(120.0, float(raw)) if raw else None
            except (TypeError, ValueError):
                retry_after = None

            # Full jitter, so two jobs on one mailbox do not retry in lockstep.
            delay = retry_after or min(90.0, 2.0**attempt) * (0.5 + random.random() / 2)
            log.warning(
                "Gmail rate limit (attempt %d/%d); retrying in %.1fs",
                attempt + 1,
                attempts,
                delay,
            )
            time.sleep(delay)
    raise RuntimeError("unreachable")  # pragma: no cover - the loop returns or raises


def clients(accounts: list[str] | None = None) -> list[GmailClient]:
    """One client per mailbox: every authorized one, or those asked for.

    Raises :class:`GmailAuthRequired` when nothing is authorized, when a
    requested account has no token, or when ``GMAILSCAN_TOKEN`` (one file)
    would be read for more than one mailbox.
    """
    available = authorized_accounts()
    if accounts is None:
        if not available:
            raise GmailAuthRequired(f"No Gmail account is authorized here. {SETUP_HINT}")
        refuse_one_token_for_many(available)
        return [GmailClient(a) for a in available]

    wanted = [a.strip().lower() for a in accounts if a.strip()]
    missing = [a for a in wanted if a not in available]
    if missing:
        raise GmailAuthRequired(
            f"No Gmail token for: {', '.join(missing)}. "
            f"Authorized here: {', '.join(available) or 'none'}. {SETUP_HINT}"
        )
    refuse_one_token_for_many(wanted)
    return [GmailClient(a) for a in wanted]


def search_all(
    query: str,
    *,
    accounts: list[str] | None = None,
    after: date | None = None,
    before: date | None = None,
    limit: int = 200,
    headers_only: bool = False,
    skip_ids: Container[str] | None = None,
) -> Iterator[EmailMessage]:
    """Run one query across every mailbox, tagging each hit with its account.

    ``limit`` applies per mailbox. A mailbox whose grant has died is logged and
    skipped so the others are still read; when every mailbox fails,
    :class:`GmailAuthRequired` is raised.
    """
    targets = clients(accounts)
    failures: list[str] = []
    for client in targets:
        try:
            yield from client.search(
                query,
                after=after,
                before=before,
                limit=limit,
                headers_only=headers_only,
                skip_ids=skip_ids,
            )
        except GmailAuthRequired as exc:
            failures.append(client.account)
            log.warning("skipping %s: %s", client.account, exc)
    if failures and len(failures) == len(targets):
        raise GmailAuthRequired(
            f"Every mailbox failed to authorize ({', '.join(failures)}). {SETUP_HINT}"
        )


def decode_message(payload: dict[str, Any], *, account: str = "") -> EmailMessage:
    """Turn a ``users.messages.get(format="full")`` response into an EmailMessage."""
    part = payload.get("payload") or {}
    headers = {
        str(h.get("name", "")).lower(): str(h.get("value", "")) for h in part.get("headers") or []
    }
    bodies = {mime: _decode_part(body_part) for mime, body_part in _body_parts(part).items()}
    return EmailMessage(
        id=str(payload.get("id", "")),
        threadId=str(payload.get("threadId", "")),
        subject=headers.get("subject", ""),
        sender=headers.get("from", ""),
        to=headers.get("to", ""),
        date=headers.get("date", ""),
        text=bodies.get("text/plain"),
        html=bodies.get("text/html"),
        account=account,
        received=_received(payload.get("internalDate")),
    )


def _windowed(query: str, after: date | None, before: date | None) -> str:
    """Append Gmail's own date operators, so the window is applied server-side."""
    if after is not None:
        query = f"{query} after:{after.strftime('%Y/%m/%d')}"
    if before is not None:
        query = f"{query} before:{before.strftime('%Y/%m/%d')}"
    return query


def _received(internal_date: Any) -> datetime | None:
    """``internalDate`` is epoch milliseconds as a string; absent on a fixture."""
    try:
        return datetime.fromtimestamp(int(internal_date) / 1000, tz=timezone.utc)
    except (TypeError, ValueError):
        return None


def _body_parts(part: dict[str, Any], *, by_reference: bool = False) -> dict[str, dict[str, Any]]:
    """The first text/plain and the first text/html part, depth-first.

    A part counts if it carries content and is not a file attachment (it has
    no filename). With ``by_reference``, a part whose content Gmail sent as
    an ``attachmentId`` counts too: that is how the client finds what to
    download. Depth-first, first-wins keeps a forwarder's own text ahead of
    the message/rfc822 it forwards.
    """
    found: dict[str, dict[str, Any]] = {}

    def walk(node: dict[str, Any]) -> None:
        mime = str(node.get("mimeType", "")).lower()
        body = node.get("body") or {}
        if (
            mime in _BODY_TYPES
            and mime not in found
            and not node.get("filename")
            and (body.get("data") or (by_reference and body.get("attachmentId")))
        ):
            found[mime] = node
        for child in node.get("parts") or []:
            walk(child)

    walk(part)
    return found


_BODY_TYPES = ("text/plain", "text/html")

# Charsets mail is commonly labelled with when the bytes are really a superset,
# keyed by Python's canonical codec name. Browsers make the same substitutions.
_CHARSET_SUPERSETS = {
    "ascii": "utf-8",
    "iso8859-1": "cp1252",
    "gb2312": "gb18030",
}


# Charsets whose bytes are not a superset of ASCII. Text in them (ISO-2022-JP
# above all) can be valid UTF-8 byte for byte and still mean something else,
# so a declaration of one of these is trusted ahead of UTF-8.
_NOT_ASCII_SUPERSETS = ("iso2022", "utf-7", "hz", "utf-16", "utf-32")


def _decode_part(part: dict[str, Any]) -> str:
    """A body part's text.

    Gmail often re-encodes a body as UTF-8 while keeping the sender's
    Content-Type, so a part labelled windows-1252 may well hold UTF-8 bytes.
    Strict UTF-8 is therefore tried first, then the declared charset, then
    Windows-1252 (what undeclared Western mail almost always is). Charsets
    that are not ASCII supersets, such as ISO-2022-JP, go by their
    declaration, since their bytes can pass as UTF-8.
    """
    raw = _b64decode(str((part.get("body") or {}).get("data") or ""))
    charset = _declared_charset(part)
    if charset and charset.startswith(_NOT_ASCII_SUPERSETS):
        return raw.decode(charset, errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    return raw.decode(charset or "cp1252", errors="replace")


def _declared_charset(part: dict[str, Any]) -> str | None:
    """The codec for the part's declared charset, or None if absent or unknown."""
    content_type = next(
        (
            str(h.get("value", ""))
            for h in part.get("headers") or []
            if str(h.get("name", "")).lower() == "content-type"
        ),
        "",
    )
    if not content_type:
        return None
    header = Message()
    header["content-type"] = content_type
    declared = header.get_content_charset()
    if not declared:
        return None
    try:
        canonical = codecs.lookup(declared).name
    except LookupError:
        return None
    return _CHARSET_SUPERSETS.get(canonical, canonical)


def _b64decode(data: str) -> bytes:
    """Gmail uses URL-safe base64, occasionally without padding."""
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def dump_path(dump_dir: Path, source: str, account: str, message_id: str) -> Path:
    """A stable filename for a dumped message, unique across mailboxes.

    The account is part of the name because the same message id can appear in
    two mailboxes.
    """
    safe_account = account.replace("@", "_at_").replace("/", "_")
    return dump_dir / f"{source}-{safe_account}-{message_id}.eml"
