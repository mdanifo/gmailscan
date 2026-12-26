"""Token files are credentials: who can read them, where they land, and
which mailbox they are read as.

Every token here is a made-up document; no test prints a token's value.
"""

from __future__ import annotations

import json
import os

import pytest

from gmailscan import GmailAuthRequired, auth, cli, clients, search_all
from gmailscan import secrets as secrets_mod


@pytest.fixture(autouse=True)
def _token_dir(monkeypatch, tmp_path):
    for key in ("GMAILSCAN_TOKEN", "GMAILSCAN_ACCOUNTS"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("GMAILSCAN_TOKEN_DIR", str(tmp_path / "tokens"))
    return tmp_path / "tokens"


def _two_mailboxes(directory):
    directory.mkdir(exist_ok=True)
    for account in ("a@example.com", "b@example.com"):
        (directory / f"token-{account}.json").write_text("{}")


# ------------------------------------------------------ owner-only writes


def test_a_new_token_is_never_readable_by_others_even_mid_write(monkeypatch, tmp_path):
    """write_text-then-chmod left the file at the umask's mode (usually
    0644) until the chmod. Check the mode at the moment the content goes in."""
    path = tmp_path / "token.json"
    seen = []
    real_fdopen = os.fdopen

    class Watching:
        def __init__(self, handle):
            self._handle = handle

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return self._handle.__exit__(*exc)

        def fileno(self):
            return self._handle.fileno()

        def write(self, text):
            seen.append(path.stat().st_mode & 0o777)
            return self._handle.write(text)

    monkeypatch.setattr(auth.os, "fdopen", lambda *a, **k: Watching(real_fdopen(*a, **k)))
    old = os.umask(0)
    try:
        auth.write_owner_only(path, "{}")
    finally:
        os.umask(old)
    assert seen == [0o600]
    assert path.stat().st_mode & 0o777 == 0o600


def test_an_existing_world_readable_token_is_narrowed_before_it_is_rewritten(monkeypatch, tmp_path):
    path = tmp_path / "token.json"
    path.write_text("old")
    path.chmod(0o644)
    seen = []
    real_fdopen = os.fdopen

    def fdopen(fd, *a, **k):
        handle = real_fdopen(fd, *a, **k)
        real_write = handle.write
        handle.write = lambda text: seen.append(path.stat().st_mode & 0o777) or real_write(text)
        return handle

    monkeypatch.setattr(auth.os, "fdopen", fdopen)
    auth.persist_token(path, '{"new": true}')
    assert seen == [0o600]
    assert json.loads(path.read_text()) == {"new": True}


def test_a_new_token_directory_is_owner_only(tmp_path):
    directory = tmp_path / "fresh" / "tokens"
    auth.make_token_dir(directory)
    assert directory.stat().st_mode & 0o777 == 0o700


def test_an_existing_token_directory_keeps_its_mode(tmp_path):
    """It may be a mount the deployment set up."""
    directory = tmp_path / "mounted"
    directory.mkdir()
    directory.chmod(0o750)
    auth.make_token_dir(directory)
    assert directory.stat().st_mode & 0o777 == 0o750


def test_hydrate_creates_an_owner_only_directory(monkeypatch, _token_dir):
    monkeypatch.setattr(
        secrets_mod,
        "_client",
        lambda region=None: _Secrets({"a@example.com": {"refresh_token": "r"}}),
    )
    secrets_mod.hydrate_tokens()
    assert _token_dir.stat().st_mode & 0o777 == 0o700


# ---------------------------------------------- secret keys as file names


class _Secrets:
    def __init__(self, stored):
        self.stored = stored
        self.reads = 0

    def get_secret_value(self, SecretId):  # noqa: N803 - mirrors boto3
        self.reads += 1
        return {"SecretString": json.dumps(self.stored)}


@pytest.mark.parametrize(
    "key",
    [
        "../../escaped@example.com",
        "a/b@example.com",
        "a\\b@example.com",
        ".hidden@example.com",
        "two..dots@example.com",
        "no-at-sign",
        "a@b@example.com",
        "spa ce@example.com",
    ],
)
def test_hydrate_skips_a_key_that_is_not_a_safe_address(monkeypatch, tmp_path, _token_dir, key):
    """Each key becomes a file name. Whoever edited the secret, a key must
    not write outside the token directory or hide a file there."""
    monkeypatch.setattr(
        secrets_mod,
        "_client",
        lambda region=None: _Secrets(
            {key: {"refresh_token": "r"}, "ok@example.com": {"refresh_token": "r"}}
        ),
    )
    assert secrets_mod.hydrate_tokens() == ["ok@example.com"]
    assert sorted(p.name for p in _token_dir.iterdir()) == ["token-ok@example.com.json"]
    assert not list(tmp_path.glob("**/*escaped*"))


def test_hydrate_with_only_unsafe_keys_fails_the_run(monkeypatch):
    monkeypatch.setattr(
        secrets_mod, "_client", lambda region=None: _Secrets({"../x@example.com": {"r": 1}})
    )
    with pytest.raises(GmailAuthRequired, match="unusable keys"):
        secrets_mod.hydrate_tokens()


def test_a_skipped_key_is_logged_without_its_token(monkeypatch, caplog):
    secret_value = "made-up-refresh-value"
    monkeypatch.setattr(
        secrets_mod,
        "_client",
        lambda region=None: _Secrets(
            {
                "../x@example.com": {"refresh_token": secret_value},
                "ok@example.com": {"refresh_token": "r"},
            }
        ),
    )
    secrets_mod.hydrate_tokens()
    assert "../x@example.com" in caplog.text
    assert secret_value not in caplog.text


@pytest.mark.parametrize("account", ["you@gmail.com", " You@Gmail.com ", "first.last+tag@x.org"])
def test_real_addresses_normalize(account):
    assert auth.normalize_account(account) == account.strip().lower()


# ------------------------------------------ one token file, many mailboxes


def test_clients_refuses_one_token_file_for_several_mailboxes(monkeypatch, tmp_path, _token_dir):
    """GMAILSCAN_TOKEN makes token_path() return one file for every account.
    Two mailboxes would both read it, and one mailbox's mail would be tagged
    as the other's."""
    _two_mailboxes(_token_dir)
    monkeypatch.setenv("GMAILSCAN_TOKEN", str(tmp_path / "one.json"))
    with pytest.raises(GmailAuthRequired, match="GMAILSCAN_TOKEN names one token file"):
        clients()
    with pytest.raises(GmailAuthRequired, match="GMAILSCAN_TOKEN"):
        clients(["a@example.com", "b@example.com"])
    with pytest.raises(GmailAuthRequired, match="GMAILSCAN_TOKEN"):
        next(search_all("x"))


def test_one_token_file_for_one_mailbox_still_works(monkeypatch, tmp_path, _token_dir):
    """jobpipe sets GMAILSCAN_TOKEN for its single mailbox."""
    _two_mailboxes(_token_dir)
    monkeypatch.setenv("GMAILSCAN_TOKEN", str(tmp_path / "one.json"))
    assert [c.account for c in clients(["a@example.com"])] == ["a@example.com"]
    monkeypatch.setenv("GMAILSCAN_ACCOUNTS", "b@example.com")
    assert [c.account for c in clients()] == ["b@example.com"]


def test_push_refuses_one_token_file_for_several_accounts(monkeypatch, tmp_path, _token_dir):
    _two_mailboxes(_token_dir)
    monkeypatch.setenv("GMAILSCAN_TOKEN", str(tmp_path / "one.json"))
    fake = _Secrets({})
    monkeypatch.setattr(secrets_mod, "_client", lambda region=None: fake)
    with pytest.raises(GmailAuthRequired, match="GMAILSCAN_TOKEN"):
        secrets_mod.push_tokens(secret_name="s")
    assert fake.reads == 0  # refused before touching AWS


# ------------------------------------------------------------ the consent


class _Creds:
    def __init__(self, granted):
        self.refresh_token = "made-up"
        self.granted_scopes = granted

    def to_json(self):
        return json.dumps({"refresh_token": self.refresh_token, "client_id": "c"})


class _Flow:
    def __init__(self, creds):
        self.credentials = creds

    def run_local_server(self, **_kw):
        return self.credentials


def _consent(monkeypatch, tmp_path, granted):
    pytest.importorskip("google_auth_oauthlib")
    from google_auth_oauthlib.flow import InstalledAppFlow

    flow = _Flow(_Creds(granted))
    monkeypatch.setattr(
        InstalledAppFlow, "from_client_secrets_file", classmethod(lambda cls, *a, **k: flow)
    )
    client_json = tmp_path / "client.json"
    client_json.write_text("{}")
    return cli.main(["--account", "a@example.com", "--client-secret-file", str(client_json)])


def test_a_grant_broader_than_read_only_is_not_saved(monkeypatch, tmp_path, _token_dir, capsys):
    """OAUTHLIB_RELAX_TOKEN_SCOPE makes oauthlib accept whatever Google
    returns. A token that can modify or send must not be stored under a
    library that promises read-only."""
    granted = [*auth.SCOPES, "https://www.googleapis.com/auth/gmail.modify"]
    assert _consent(monkeypatch, tmp_path, granted) == 1
    assert not (_token_dir / "token-a@example.com.json").exists()
    err = capsys.readouterr().err
    assert "gmail.modify" in err and "made-up" not in err


def test_sign_in_identity_scopes_are_not_a_reason_to_refuse(monkeypatch, tmp_path, _token_dir):
    granted = f"{auth.SCOPES[0]} openid https://www.googleapis.com/auth/userinfo.email"
    assert _consent(monkeypatch, tmp_path, granted) == 0
    token = _token_dir / "token-a@example.com.json"
    assert token.exists()
    assert token.stat().st_mode & 0o777 == 0o600
    assert _token_dir.stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize("account", ["../x@example.com", "a/b@example.com", "nobody"])
def test_the_cli_refuses_an_account_that_is_not_an_address(account, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--account", account])
    assert exc.value.code == 2
    assert "not a mailbox address" in capsys.readouterr().err
