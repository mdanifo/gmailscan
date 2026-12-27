"""Decoding mail that real senders get wrong, or that Gmail sends oddly.

Every message here is made up. The shapes follow what Gmail's
``users.messages.get(format=full)`` returns: transfer encoding already
undone, base64url without padding, and the bytes either left in the sender's
charset or re-encoded as UTF-8 under the original label.
"""

from __future__ import annotations

import base64
import json

import pytest

from gmailscan import GmailClient, decode_message


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _part(mime, raw: bytes | None = None, *, charset=None, filename="", ref=None, headers=None):
    hdrs = list(headers or [])
    if charset is not None:
        hdrs.append({"name": "Content-Type", "value": f"{mime}; charset={charset}"})
    body: dict = {}
    if raw is not None:
        body["data"] = _b64(raw)
    if ref is not None:
        body["attachmentId"] = ref
    return {"mimeType": mime, "filename": filename, "headers": hdrs, "body": body}


def _message(*parts, msg_id="m1", root="multipart/alternative", labels=None):
    payload = {
        "id": msg_id,
        "threadId": "t1",
        "payload": {
            "mimeType": root,
            "headers": [{"name": "Subject", "value": "Your order"}],
            "parts": list(parts),
        },
    }
    if labels is not None:
        payload["labelIds"] = labels
    return payload


# ----------------------------------------------------------------- charsets


def test_a_declared_windows_1252_body_decodes_cleanly():
    raw = "Café order – £5 “thanks”".encode("cp1252")
    msg = decode_message(_message(_part("text/plain", raw, charset="windows-1252")))
    assert msg.text == "Café order – £5 “thanks”"


def test_a_body_gmail_re_encoded_as_utf_8_keeps_its_windows_1252_label():
    """Gmail often converts a body to UTF-8 but leaves the original
    Content-Type, so the label must not win over bytes that are valid UTF-8."""
    raw = "Order shipped – it’s on its way".encode()
    for label in ("windows-1252", "iso-8859-1"):
        msg = decode_message(_message(_part("text/plain", raw, charset=label)))
        assert msg.text == "Order shipped – it’s on its way"


def test_a_declared_charset_still_decodes_what_is_not_utf_8():
    raw = "Façade €5 résumé".encode("iso-8859-15")
    msg = decode_message(_message(_part("text/plain", raw, charset="iso-8859-15")))
    assert msg.text == "Façade €5 résumé"


def test_iso_2022_jp_goes_by_its_declaration_though_its_bytes_pass_as_utf_8():
    raw = "ご注文".encode("iso2022_jp")
    raw.decode("utf-8")  # 7-bit escapes: valid UTF-8, wrong text
    msg = decode_message(_message(_part("text/plain", raw, charset="ISO-2022-JP")))
    assert msg.text == "ご注文"


def test_latin_1_is_read_as_windows_1252_like_a_browser_would():
    """Mail labelled iso-8859-1 routinely carries cp1252's curly quotes in
    0x80-0x9f, where real Latin-1 has invisible control characters."""
    raw = "“quoted” naïve".encode("cp1252")
    msg = decode_message(_message(_part("text/html", raw, charset='"ISO-8859-1"')))
    assert msg.html == "“quoted” naïve"


@pytest.mark.parametrize("label", ["latin1", "ISO_8859-1", "l1", "iso8859_1"])
def test_every_spelling_of_latin_1_gets_the_same_treatment(label):
    raw = "“ok”".encode("cp1252")
    assert decode_message(_message(_part("text/plain", raw, charset=label))).text == "“ok”"


def test_us_ascii_that_is_really_utf_8_is_read_as_utf_8():
    raw = "Résumé received".encode()
    msg = decode_message(_message(_part("text/plain", raw, charset="us-ascii")))
    assert msg.text == "Résumé received"


def test_a_declared_utf_8_body_is_unchanged():
    raw = "Zoë 🎉".encode()
    msg = decode_message(_message(_part("text/plain", raw, charset="UTF-8")))
    assert msg.text == "Zoë 🎉"


def test_an_undeclared_non_utf_8_body_falls_back_to_windows_1252():
    raw = "Señor – 10€".encode("cp1252")
    assert decode_message(_message(_part("text/plain", raw))).text == "Señor – 10€"


def test_an_undeclared_utf_8_body_still_reads_as_utf_8():
    raw = "Señor – 10€".encode()
    assert decode_message(_message(_part("text/plain", raw))).text == "Señor – 10€"


def test_an_unknown_charset_is_guessed_rather_than_raised():
    raw = b"plain words"
    msg = decode_message(_message(_part("text/plain", raw, charset="x-made-up")))
    assert msg.text == "plain words"


def test_a_shift_jis_body_decodes():
    raw = "ご注文ありがとうございます".encode("shift_jis")
    msg = decode_message(_message(_part("text/plain", raw, charset="Shift_JIS")))
    assert msg.text == "ご注文ありがとうございます"


def test_the_charset_is_read_per_part():
    """A multipart/alternative can declare a different charset on each side."""
    msg = decode_message(
        _message(
            _part("text/plain", "caf\u00e9".encode("cp1252"), charset="windows-1252"),
            _part("text/html", "<p>caf\u00e9</p>".encode(), charset="utf-8"),
        )
    )
    assert (msg.text, msg.html) == ("café", "<p>café</p>")


# ----------------------------------------------------------- odd structure


def test_mime_type_case_does_not_hide_a_body():
    msg = decode_message(_message(_part("TEXT/HTML", b"<p>shouting</p>")))
    assert msg.html == "<p>shouting</p>"


def test_a_text_file_attachment_is_not_the_body():
    """A .txt or .csv attachment is text/plain too. Before the real body, it
    used to be taken as the message."""
    msg = decode_message(
        _message(
            _part("text/plain", b"sku,qty\n1,2", filename="order.csv"),
            {
                "mimeType": "multipart/alternative",
                "parts": [
                    _part("text/plain", b"Your order shipped."),
                    _part("text/html", b"<p>Your order shipped.</p>"),
                ],
            },
            root="multipart/mixed",
        )
    )
    assert msg.text == "Your order shipped."


def test_a_message_that_is_only_an_attachment_has_no_body():
    msg = decode_message(
        _message(_part("text/plain", b"just a file", filename="notes.txt"), root="multipart/mixed")
    )
    assert msg.text is None and msg.html is None


def test_related_inline_images_do_not_hide_the_html():
    msg = decode_message(
        _message(
            _part("text/plain", b"See the picture."),
            {
                "mimeType": "multipart/related",
                "parts": [
                    _part("text/html", b'<img src="cid:logo">'),
                    _part("image/png", b"\x89PNG", filename="logo.png"),
                ],
            },
        )
    )
    assert msg.html == '<img src="cid:logo">'


# ------------------------------------------------ whitespace-only text parts


def test_a_whitespace_only_text_part_defers_to_the_html():
    """Some newsletters put a lone newline in text/plain and everything in
    the HTML. text keeps exactly what was sent (consumers test it for None);
    text_first skips it."""
    msg = decode_message(
        _message(_part("text/plain", b" \r\n"), _part("text/html", b"<p>The news</p>"))
    )
    assert msg.text == " \r\n"
    assert msg.text_first == "<p>The news</p>"


def test_a_whitespace_only_html_part_defers_to_the_text():
    msg = decode_message(_message(_part("text/plain", b"Real words"), _part("text/html", b"\n")))
    assert msg.html_first == "Real words"


def test_nothing_but_whitespace_is_empty():
    msg = decode_message(_message(_part("text/plain", b"\n"), _part("text/html", b" ")))
    assert msg.text_first == "" and msg.html_first == ""


# -------------------------------------------------- bodies sent by reference


class _Exec:
    def __init__(self, value):
        self._value = value

    def execute(self):
        return self._value


class _Service:
    """messages.get / threads.get / messages.attachments.get, recorded."""

    def __init__(self, message=None, thread=None, attachments=None):
        self.message = message
        self.thread = thread
        self.attachments_by_id = attachments or {}
        self.fetched: list[tuple[str, str]] = []
        self.gets: list[dict] = []

    def users(self):
        return self

    def messages(self):
        return self

    def threads(self):
        return _Threads(self)

    def attachments(self):
        return _Attachments(self)

    def list(self, **_kw):
        return _Exec({"messages": [{"id": self.message["id"], "threadId": "t1"}]})

    def get(self, **kw):
        self.gets.append(kw)
        return _Exec(self.message)


class _Threads:
    def __init__(self, service):
        self._service = service

    def get(self, **_kw):
        return _Exec(self._service.thread)


class _Attachments:
    def __init__(self, service):
        self._service = service

    def get(self, *, userId, messageId, id):  # noqa: A002 - Google's names
        self._service.fetched.append((messageId, id))
        return _Exec({"data": self._service.attachments_by_id[id], "size": 1})


def _big_newsletter(msg_id="m1", labels=None):
    return _message(
        _part("text/plain", b" "),
        _part("text/html", ref="ref-html"),
        msg_id=msg_id,
        labels=labels,
    )


def test_a_body_gmail_sent_by_reference_is_downloaded():
    service = _Service(
        message=_big_newsletter(), attachments={"ref-html": _b64(b"<p>Long issue</p>")}
    )
    msg = GmailClient("me@example.com", service=service).get_message("m1")
    assert msg.html == "<p>Long issue</p>"
    assert msg.text_first == "<p>Long issue</p>"
    assert service.fetched == [("m1", "ref-html")]


def test_search_downloads_referenced_bodies_too():
    service = _Service(message=_big_newsletter(), attachments={"ref-html": _b64(b"<p>x</p>")})
    [msg] = GmailClient("me@example.com", service=service).search("x")
    assert msg.html == "<p>x</p>"


def test_get_thread_downloads_referenced_bodies_of_the_messages_it_keeps():
    service = _Service(
        thread={
            "id": "t1",
            "messages": [
                _big_newsletter("m1", labels=["INBOX"]),
                _big_newsletter("m2", labels=["DRAFT"]),
            ],
        },
        attachments={"ref-html": _b64(b"<p>x</p>")},
    )
    [msg] = GmailClient("me@example.com", service=service).get_thread("t1")
    assert msg.html == "<p>x</p>"
    assert service.fetched == [("m1", "ref-html")]  # the skipped draft costs nothing


def test_file_attachments_are_never_downloaded():
    message = _message(
        _part("text/plain", b"See attached."),
        _part("text/plain", filename="big-log.txt", ref="ref-file"),
        _part("application/pdf", filename="invoice.pdf", ref="ref-pdf"),
        root="multipart/mixed",
    )
    service = _Service(message=message)
    msg = GmailClient("me@example.com", service=service).get_message("m1")
    assert msg.text == "See attached."
    assert service.fetched == []


def test_headers_only_downloads_nothing():
    service = _Service(message=_big_newsletter())
    GmailClient("me@example.com", service=service).get_message("m1", headers_only=True)
    assert service.fetched == []


def test_decode_message_alone_leaves_an_unfetched_reference_as_none():
    """Without a client there is nothing to download with. The part stays
    absent (None), as before, rather than turning into an empty string."""
    msg = decode_message(_big_newsletter())
    assert msg.html is None


@pytest.mark.parametrize("mime", ["text/plain", "text/html"])
def test_the_download_goes_through_the_backoff(monkeypatch, mime):
    from gmailscan import client as client_module

    calls = []
    real = client_module._with_backoff
    monkeypatch.setattr(
        client_module, "_with_backoff", lambda request: calls.append(request) or real(request)
    )
    message = _message(_part(mime, ref="r1"))
    service = _Service(message=message, attachments={"r1": _b64(b"body")})
    GmailClient("me@example.com", service=service).get_message("m1")
    assert len(calls) == 2  # the message, then its body


def test_a_content_type_without_a_charset_is_treated_as_undeclared():
    raw = "Señor".encode("cp1252")
    part = _part("text/plain", raw, headers=[{"name": "Content-Type", "value": "text/plain"}])
    assert decode_message(_message(part)).text == "Señor"


# ------------------------------------------- a referenced body that fails


def _http_error(status: int, message: str = "error"):
    from googleapiclient.errors import HttpError

    class _Resp(dict):
        reason = "error"

    resp = _Resp()
    resp.status = status
    return HttpError(resp, json.dumps({"error": {"message": message}}).encode())


class _FailingAttachments(_Attachments):
    def __init__(self, service, error):
        super().__init__(service)
        self._error = error

    def get(self, **_kw):
        error = self._error

        class _Req:
            def execute(self):
                raise error

        return _Req()


def _failing_service(error, message=None, thread=None):
    service = _Service(message=message or _big_newsletter(), thread=thread)
    service.attachments = lambda: _FailingAttachments(service, error)
    return service


@pytest.mark.parametrize("status", [400, 404, 410])
def test_a_body_gmail_refuses_is_left_out_and_the_search_goes_on(status, caplog):
    """jobpipe lists a whole sweep window. One message whose body Gmail will
    not hand over must not fail the sweep on every run; its body stays None,
    as it was before referenced bodies were fetched."""
    service = _failing_service(_http_error(status))
    [msg] = GmailClient("me@example.com", service=service).search("x")
    assert msg.html is None
    assert msg.text == " "  # the inline part is untouched
    assert f"HTTP {status}" in caplog.text and "m1" in caplog.text


def test_get_thread_leaves_out_a_refused_body_too():
    thread = {"id": "t1", "messages": [_big_newsletter("m1", labels=["INBOX"])]}
    service = _failing_service(_http_error(404), thread=thread)
    [msg] = GmailClient("me@example.com", service=service).get_thread("t1")
    assert msg.html is None


@pytest.mark.parametrize("status", [401, 403])
def test_an_auth_failure_on_a_body_still_raises(status):
    """Every later read would fail the same way; the caller must hear it."""
    from googleapiclient.errors import HttpError

    service = _failing_service(_http_error(status, "insufficientPermissions"))
    with pytest.raises(HttpError):
        list(GmailClient("me@example.com", service=service).search("x"))


@pytest.mark.parametrize("status", [429, 503])
def test_a_rate_limit_or_outage_that_outlasts_the_backoff_still_raises(monkeypatch, status):
    from googleapiclient.errors import HttpError

    monkeypatch.setattr("time.sleep", lambda _: None)
    service = _failing_service(_http_error(status, "rateLimitExceeded"))
    with pytest.raises(HttpError):
        list(GmailClient("me@example.com", service=service).search("x"))
