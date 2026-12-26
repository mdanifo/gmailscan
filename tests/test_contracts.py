"""What the projects that use gmailscan rely on, pinned so a change can't
quietly break them.

Each test names the consumer that depends on the behaviour. Changing one of
these is a breaking change: say so in the CHANGELOG and tell that project
before releasing. The consumers, as of v0.6.1:

- jobpipe (open-job-aggregator): subclasses GmailClient, reads threads, polls
  with list_ids and skip_ids, and calls ``client.service`` directly.
- virtual-closet: clients(), search(), raw() + dump_path(), and its own token
  store built on token_path() and authorized_accounts().
- amazon-ledger: search_all() and html_first.

Several behaviours already have tests elsewhere (field order, text_first and
html_first, skip_ids, per-mailbox limit, received, drafts in threads,
list_ids, dump_path). This file covers the rest.
"""

from __future__ import annotations

import base64
from datetime import timezone
from email.utils import parseaddr, parsedate_to_datetime
from pathlib import Path

import pytest

import gmailscan
from gmailscan import (
    SETUP_HINT,
    GmailAuthRequired,
    GmailClient,
    authorized_accounts,
    clients,
    decode_message,
    token_dir,
    token_path,
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for key in ("GMAILSCAN_TOKEN", "GMAILSCAN_TOKEN_DIR", "GMAILSCAN_ACCOUNTS"):
        monkeypatch.delenv(key, raising=False)


def _b64(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def _message(msg_id="m1", *, headers=None, parts=None, labels=None, internal_date=None):
    payload = {
        "id": msg_id,
        "threadId": "t1",
        "payload": {
            "mimeType": "multipart/alternative",
            "headers": [{"name": k, "value": v} for k, v in (headers or {}).items()],
            "parts": parts if parts is not None else [],
        },
    }
    if labels is not None:
        payload["labelIds"] = labels
    if internal_date is not None:
        payload["internalDate"] = internal_date
    return payload


class _Exec:
    def __init__(self, value):
        self._value = value

    def execute(self):
        return self._value


class _Service:
    """Gmail's messages and threads surfaces, counting every call."""

    def __init__(self, messages=(), thread=None):
        self._messages = {m["id"]: m for m in messages}
        self._thread = thread
        self.calls = 0

    def users(self):
        self.calls += 1
        return self

    def messages(self):
        return self

    def threads(self):
        return self

    def list(self, **_kw):
        return _Exec({"messages": [{"id": i, "threadId": "t1"} for i in self._messages]})

    def get(self, *, userId, id, format, **_kw):  # noqa: A002 - Google's names
        if self._thread is not None and id == self._thread["id"]:
            return _Exec(self._thread)
        return _Exec(self._messages[id])


# ------------------------------------------------------------- the message


def test_sender_and_to_are_the_raw_headers_for_parseaddr():
    """jobpipe extract.py runs parseaddr on both; virtual-closet lululemon.py
    calls sender.lower(). Neither strips a display name first."""
    msg = decode_message(
        _message(
            headers={
                "From": '"Shop, Inc." <orders@example.com>',
                "To": "Pat Doe <pat@example.com>",
            }
        )
    )
    assert msg.sender == '"Shop, Inc." <orders@example.com>'
    assert parseaddr(msg.sender) == ("Shop, Inc.", "orders@example.com")
    assert parseaddr(msg.to) == ("Pat Doe", "pat@example.com")


def test_missing_headers_are_empty_strings_never_none():
    """virtual-closet calls sender.lower() with no None guard."""
    msg = decode_message(_message())
    assert (msg.sender, msg.to, msg.subject, msg.date) == ("", "", "", "")


def test_date_is_the_raw_header_that_parsedate_to_datetime_reads():
    """All three parse msg.date themselves with parsedate_to_datetime."""
    raw = "Mon, 24 Aug 2026 10:02:11 -0400"
    msg = decode_message(_message(headers={"Date": raw}))
    assert msg.date == raw
    assert parsedate_to_datetime(msg.date).utcoffset().total_seconds() == -4 * 3600


def test_a_missing_part_is_none_not_an_empty_string():
    """jobpipe and virtual-closet test `text is None` / `html is None` to tell
    which parts a message has."""
    only_html = decode_message(
        _message(parts=[{"mimeType": "text/html", "body": {"data": _b64("<p>x</p>")}}])
    )
    assert only_html.text is None and only_html.html == "<p>x</p>"
    only_text = decode_message(
        _message(parts=[{"mimeType": "text/plain", "body": {"data": _b64("x")}}])
    )
    assert only_text.html is None and only_text.text == "x"


def test_headers_only_leaves_both_bodies_none():
    """jobpipe backfill_replied.py and scan_report.py read headers only."""
    metadata = _message(headers={"Subject": "Hi", "From": "a@example.com"})
    metadata["payload"].pop("parts")
    client = GmailClient("me@example.com", service=_Service([metadata]))
    [msg] = list(client.search("x", headers_only=True))
    assert msg.text is None and msg.html is None
    assert msg.subject == "Hi"


def test_received_is_timezone_aware_utc():
    """jobpipe inbound.py compares it with aware datetimes."""
    msg = decode_message(_message(internal_date="1756044131000"))
    assert msg.received is not None and msg.received.tzinfo is timezone.utc


# ------------------------------------------------------------------ threads


def test_get_thread_keeps_gmails_oldest_first_order():
    """jobpipe inbound.py takes [0] as the original pitch, and packaging.py
    and draft_reply.py take [-1] as the latest reply."""
    thread = {
        "id": "t1",
        "messages": [_message(f"m{i}", internal_date=str(1756044131000 + i)) for i in range(4)],
    }
    client = GmailClient("me@example.com", service=_Service(thread=thread))
    assert [m.id for m in client.get_thread("t1")] == ["m0", "m1", "m2", "m3"]


def test_thread_messages_are_tagged_with_the_mailbox():
    thread = {"id": "t1", "messages": [_message("m1")]}
    client = GmailClient("Me@Example.com", service=_Service(thread=thread))
    assert client.get_thread("t1")[0].account == "me@example.com"


# ------------------------------------------------------------------- search


def test_search_touches_nothing_until_iterated():
    """virtual-closet base.py and jobpipe sync_run.py catch GmailAuthRequired
    around the loop, not around the call, so the error must come on
    iteration."""
    service = _Service([_message("m1")])
    results = GmailClient("me@example.com", service=service).search("x")
    assert service.calls == 0
    assert [m.id for m in results] == ["m1"]


def test_an_auth_failure_surfaces_on_iteration(monkeypatch, tmp_path):
    monkeypatch.setenv("GMAILSCAN_TOKEN_DIR", str(tmp_path))
    results = GmailClient("nobody@example.com").search("x")  # no token file: no raise yet
    with pytest.raises(GmailAuthRequired):
        next(iter(results))


def test_a_message_in_two_mailboxes_comes_back_once_per_mailbox(monkeypatch, tmp_path):
    """jobpipe sync.py and virtual-closet dedup themselves; gmailscan must not."""
    monkeypatch.setenv("GMAILSCAN_TOKEN_DIR", str(tmp_path))
    for account in ("a@example.com", "b@example.com"):
        token_path(account).write_text("{}")
    service = _Service([_message("same-id")])
    monkeypatch.setattr(GmailClient, "service", property(lambda self: service))
    hits = list(gmailscan.search_all("x"))
    assert [(h.account, h.id) for h in hits] == [
        ("a@example.com", "same-id"),
        ("b@example.com", "same-id"),
    ]


# ------------------------------------------------------- clients and tokens


def test_clients_lowercases_the_requested_names(monkeypatch, tmp_path):
    """virtual-closet passes addresses from its own config."""
    monkeypatch.setenv("GMAILSCAN_TOKEN_DIR", str(tmp_path))
    token_path("a@example.com").write_text("{}")
    assert [c.account for c in clients([" A@Example.com "])] == ["a@example.com"]


def test_authorized_accounts_skips_jobpipes_drafts_tokens(monkeypatch, tmp_path):
    """jobpipe keeps a second grant as drafts-token-<address>.json in the same
    directory. It must not be read as a mailbox."""
    monkeypatch.setenv("GMAILSCAN_TOKEN_DIR", str(tmp_path))
    (tmp_path / "token-a@example.com.json").write_text("{}")
    (tmp_path / "drafts-token-a@example.com.json").write_text("{}")
    assert authorized_accounts() == ["a@example.com"]


def test_a_token_written_at_token_path_is_found_by_authorized_accounts(monkeypatch, tmp_path):
    """virtual-closet's own token store writes token_path(account) and then
    relies on authorized_accounts() finding it."""
    monkeypatch.setenv("GMAILSCAN_TOKEN_DIR", str(tmp_path))
    token_path("New@Example.com").write_text("{}")
    assert authorized_accounts() == ["new@example.com"]
    assert token_path("new@example.com").parent == token_dir() == tmp_path


def test_a_subclass_token_file_is_what_service_and_health_read(monkeypatch, tmp_path):
    """jobpipe subclasses GmailClient, overrides token_file(), and constructs
    it with account as a keyword."""
    custom = tmp_path / "elsewhere.json"
    seen = []

    class Legacy(GmailClient):
        def __init__(self, account="", **kwargs):
            super().__init__(account, **kwargs)

        def token_file(self) -> Path:
            return custom

    def fake_load(account, *, path=None):
        seen.append(("load", path))
        raise GmailAuthRequired("stop here")

    monkeypatch.setattr("gmailscan.client.load_credentials", fake_load)
    monkeypatch.setattr(
        "gmailscan.client.health", lambda account, *, path=None: seen.append(("health", path))
    )
    client = Legacy(account="me@example.com")
    client.health()
    with pytest.raises(GmailAuthRequired):
        client.service  # noqa: B018 - the property is the call under test
    assert seen == [("health", custom), ("load", custom)]


def test_an_injected_service_is_handed_back_as_is():
    """jobpipe packaging.py and draft_reply.py call
    client.service.users().messages().get(...) directly."""
    service = _Service()
    assert GmailClient("me@example.com", service=service).service is service


def test_the_auth_error_names_gmailscan_auth():
    """jobpipe and virtual-closet tests check their error screens for it."""
    assert "gmailscan-auth" in SETUP_HINT


def test_the_names_the_adapters_re_export_stay_public():
    """jobpipe gmail/client.py and virtual-closet email_ingest/gmail_client.py
    re-export these from the top-level package."""
    for name in (
        "SCOPES",
        "SETUP_HINT",
        "EmailMessage",
        "GmailAuthRequired",
        "GmailClient",
        "GmailUnavailable",
        "authorized_accounts",
        "clients",
        "decode_message",
        "dump_path",
        "load_credentials",
        "persist_token",
        "search_all",
        "token_path",
    ):
        assert name in gmailscan.__all__, name
    from gmailscan.auth import token_dir as auth_token_dir  # jobpipe drafts.py

    assert callable(auth_token_dir)


def test_with_backoff_keeps_its_name():
    """A jobpipe test greps gmailscan's source for _with_backoff to prove
    retries are in the library."""
    from gmailscan import client

    assert callable(client._with_backoff)
