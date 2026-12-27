# Changelog

One entry per release: what it fixes, what it adds, what it breaks.

Pin a tag: `gmailscan @ git+https://github.com/mdanifo/gmailscan@v0.7.1`.

## v0.7.1 (2026-12-26)

**Take this instead of v0.7.0.** v0.7.0 garbled mail that Gmail had re-encoded
as UTF-8 under its original windows-1252 label ("–" read as "â€“").

Fixes
- Body parts are decoded as strict UTF-8 first, then by their declared
  charset, then as Windows-1252. Charsets that are not ASCII supersets
  (ISO-2022-JP, UTF-7, HZ, UTF-16/32) still go by their declaration.

## v0.7.0 (2026-12-26)

**Take this if you read mail with accented or non-Latin text, run long
rescans, or keep tokens in AWS.**

Fixes

- Body parts are decoded in the charset their Content-Type declares. Labels
  mail commonly gets wrong are read as their superset (ascii as UTF-8,
  Latin-1 as Windows-1252, GB2312 as GB18030); with no usable declaration,
  UTF-8 is tried, then Windows-1252. Text that used to fill with U+FFFD now
  decodes.
- A text/plain or text/html part Gmail sends by reference (`attachmentId`,
  no `data`) is downloaded by `get_message()`, `search()` and
  `get_thread()`, through the backoff. A client error for that one part is
  logged and the body left `None`; 401, 403, and rate limits or outages that
  outlast the backoff still raise.
- A part with a filename is an attachment, never the body. Body MIME types
  match case-insensitively.
- Token files are created 0600 before anything is written, and an existing
  one is narrowed first; a new token directory is created 0700.
- `hydrate_tokens()` skips secret keys that are not a safe address, so a
  key like `../x` cannot write outside the token directory.
- `gmailscan-auth` refuses to save a grant with scopes beyond read-only mail
  and sign-in identity, and rejects an `--account` that is not an address.

Adds

- A `search()` or `list_ids()` that stops at its `limit` while more mail
  matches logs a warning (the limit and the window, never the query or the
  mailbox) and sets `GmailClient.truncated`.
- `gmailscan.auth.write_owner_only()`, `make_token_dir()` and
  `normalize_account()`.
- `tests/test_contracts.py`: the behaviour jobpipe, virtual-closet and
  amazon-ledger rely on, each test naming the consumer.

Breaks

- `clients()`, `search_all()` and `push_tokens()` raise `GmailAuthRequired`
  when `GMAILSCAN_TOKEN` is set and more than one mailbox is in play, since
  every mailbox would read the one file. One mailbox works as before.
- `text_first` and `html_first` treat a whitespace-only part as absent.
  `text` and `html` themselves are unchanged in kind: `None` when a part is
  absent, exactly what was sent otherwise.
- A message whose only text part is a file attachment now has `text` of
  `None`.

## v0.6.1 (2026-12-24)

**Take this if you run `gmailscan-auth --push`. Library callers need nothing
from it.**

Fixes

- `gmailscan-auth --push` no longer falls back to a secret named plain
  `gmail-tokens`. A push that left off `--secret-name` wrote a full copy of
  every token to a secret no deployment read.

Breaks

- `gmailscan-auth --push` without `--secret-name` now exits with a usage
  error (status 2) before contacting AWS. Add `--secret-name` to any script
  that pushes. `hydrate_tokens()`, `push_tokens()` and `read_meta()` keep their default.

## v0.6.0 (2026-11-20)

**Take this if you read threads to tell whether the owner replied.**

Fixes

- `get_thread()` skips unsent drafts: any message labelled `DRAFT`,
  including discarded drafts labelled `DRAFT` and `TRASH`. Gmail's
  `threads.get` returns them with the sent and received mail, and a draft
  carries the owner's `From`, so a caller splitting the thread by sender
  counted a saved draft as a sent reply.

Adds

- `get_thread(include_drafts=True)` returns the drafts as before.

Breaks

- `get_thread()` returns fewer messages for a thread holding a draft. A caller
  that wanted the drafts passes `include_drafts=True`. No known consumer does.

## v0.5.0 (2026-10-12)

Adds

- `GmailClient.list_ids(query, after=, before=, limit=)`: the ids of the
  messages a query matches, as `MessageRef(id, threadId)`, none of them read.
  5 quota units per call for up to 500 ids, against 20 to read each message.
- `GmailClient.get_message(message_id, headers_only=)`: read one message by
  id, through the same backoff as everything else.
- `search(skip_ids=...)` and `search_all(skip_ids=...)`: ids in the container
  are listed but never read, and do not count toward `limit`. Any container
  works, a set or an object whose `__contains__` asks a database. This is for
  sweeps that cover a fixed window every run and were paying to re-read mail
  they had already processed.
- `MessageRef` is exported.

Fixes

- `search()` lists up to 500 ids per call (Gmail's ceiling) instead of 100, so
  a large sweep makes a fifth of the list calls. It still never lists more ids
  than it will read, unless `skip_ids` is given.

Breaks

- Nothing.

## v0.4.1 (2026-10-10)

Nothing the package does has changed. This release exists to put a wheel on the
release page, and to prove the workflow that put it there.

Adds

- A wheel and sdist attached to every release, built by a workflow that runs
  on the tag. `pip install "gmailscan @ https://github.com/mdanifo/gmailscan/releases/download/v0.4.1/gmailscan-0.4.1-py3-none-any.whl"`
  needs no git, which every consumer image was installing and purging around
  the git+https form.
- The release workflow refuses a tag whose version does not match
  `__version__` or has no CHANGELOG entry, and runs the suite on the tagged
  commit first.
- Two more test tiers: `gmailscan-auth` run as a subprocess through its entry
  point, and the real google-auth and discovery-client stack against a local
  fake Google, quota refusals and a revoked grant included. Coverage is 100%
  and CI fails under 95%.
- `pytest-cov` in the `dev` extra.

Fixes

- `gmailscan-auth --push` without boto3 exits 1 with the install command, as
  it always did in practice; a dead branch that promised exit 2 is gone.

Breaks

- Nothing.

## v0.4.0 (2026-10-02)

Fixes

- `gmailscan-auth --status --json` carries the status. It was documented as
  machine-readable `--status` output and held only the token directory and the
  account list; it now reports each account's `state`, `detail` and grant age,
  and performs the same refresh `--status` does.
- `--status` reports `health()`'s verdict instead of classifying a grant with
  its own code, so the CLI and a consumer's status screen cannot disagree about
  a mailbox. Exit status is non-zero unless every grant is `ok`.
- `push_tokens()` only falls back to creating the secret when the put says it
  is missing. Before, any error on the put (an AccessDenied, say) was retried
  as a create, which failed with "already exists" and pointed at the wrong
  problem.
- `search()` asks Gmail for only as many message ids as `limit` leaves to
  fetch, instead of 100 a page regardless.

Adds

- `health_detail(account)`: `health()` plus the reason, for a status screen or
  a log.
- `search(before=...)` and `search_all(before=...)`, alongside `after`.
- `EmailMessage.received`: Gmail's `internalDate` as a UTC `datetime`, the
  timestamp to sort or window by. `None` on a hand-built fixture.
- `py.typed`. The package passes strict mypy, so a consumer can drop its
  `ignore_missing_imports` override for `gmailscan.*` and any `type: ignore`
  on a `GmailClient` subclass.
- CI on pull requests and `main`: ruff, ruff format, strict mypy, pytest on
  3.10 and 3.12.
- After a consent, the CLI says to `--push` if anything unattended uses the
  grant.

Breaks

- The `--status` output changed again: the status column is now the `health()`
  state name (`OK`, `REVOKED`, `EXPIRED`, `CONFIGURED`, `MISSING`) and the
  `REFRESHED`/`DEAD`/`UNREADABLE` words are gone. Nothing known parses it.
- `--status --json` gained a `health` key and may now exit non-zero. The
  `token_dir` and `accounts` keys are unchanged.

## v0.3.0 (2026-09-13)

**Take this if you call `get_thread()` or `raw()`.**

Fixes

- `get_thread()` and `raw()` wait out Gmail's per-minute quota the way
  `search()` has since v0.2.0. On v0.2.x one quota refusal on a thread read
  raised at once.

Adds

- `health(account)` and `GmailClient.health()`: refresh the grant and report
  `missing`, `configured`, `expired`, `revoked` or `ok`. `is_configured()` still
  only checks that the token file exists, and still answers `True` for a
  revoked grant.
- One INFO line per client built: `gmailscan 0.3.0 reading <address>`.
- README: the quota model (6,000 units per mailbox per minute, what each call
  costs, how to size `limit` and `after`), and a test consumers can copy to
  catch an environment running something other than its pin. Also that the CLI
  wants both extras, `gmailscan[auth,secrets]`.

Breaks

- Nothing.

## v0.2.1 (2026-09-05)

Fixes

- The backoff could not outlast the quota window. It gave up after about 26
  seconds against a limit Gmail meters per minute, so a long sweep died just
  before the window reset. Now nine attempts, each wait capped at 90 seconds,
  and `Retry-After` honoured (clamped to 120 seconds).

Breaks

- Nothing, though a sweep that hits the quota now sleeps for up to several
  minutes rather than raising. A caller with its own timeout should allow for
  that.

## v0.2.0 (2026-09-05)

Take v0.2.1 instead: this one's backoff gives up before the quota window
resets.

Fixes

- `search()` retries rate limits and transient server errors (429, 5xx, and the
  403 that says `rateLimitExceeded`) instead of raising on the first. Before
  this, one refusal ended the sweep. A real 403, meaning a revoked grant or the
  wrong scope, still raises at once.

Adds

- `search(headers_only=True)` and `search_all(headers_only=True)`: fetch just
  From, To, Subject and Date. `text` and `html` come back `None`, so it is
  opt-in.

Breaks

- Nothing.

## v0.1.5 (2026-08-31)

Fixes

- `__version__` and `pyproject.toml` match the tag. Every earlier tag reports
  `0.1.0`, so a version check against any of them means nothing.

Breaks

- Nothing.

## v0.1.4 (2026-08-31)

Fixes

- `gmailscan-auth --status` shows how old each grant is, from a `.granted`
  sidecar written at consent, instead of the access token's expiry. That
  expiry is about an hour out and renews itself; it read as a deadline and hid
  the number that matters. Grants made before this show "granted date unknown"
  until the account is re-consented.

Breaks

- The `--status` output changed: `expires <timestamp>` became
  `granted Nd ago (<date>)`. Anything parsing it needs updating.

## v0.1.3 (2026-08-31)

Fixes

- Only `id`, `subject`, `sender` and `date` are required to build an
  `EmailMessage`. `threadId`, `text` and `html` got defaults, so a hand-built
  fixture for mail that never threads no longer has to invent them.

Breaks

- **Positional construction.** `threadId` moved from second place to after
  `html`. `EmailMessage("id", "thread", "subject", ...)` now puts the thread id
  in `subject` without an error. Keyword arguments are unaffected.

## v0.1.2 (2026-08-31)

Adds

- `GmailClient.token_file()`, a hook for a consumer that keeps its own
  pre-gmailscan token setting, and `load_credentials(path=...)`. Discovery,
  `is_configured` and credential loading then cannot disagree about which file
  is authoritative.

Breaks

- Nothing.

## v0.1.1 (2026-08-31)

Fixes

- `search_all()` skips a mailbox whose grant has died and reads the rest,
  logging a warning. Before, the first dead mailbox aborted the sweep and hid
  the healthy one's mail.

Breaks

- A single dead mailbox no longer raises. A caller that relied on
  `GmailAuthRequired` to notice one needs `health()` (v0.3.0) or the log
  warning. It still raises when every mailbox fails.

## v0.1.0 (2026-08-31)

- One read-only Gmail client in place of the three that `amazon-ledger`,
  `open-job-aggregator` and `virtual-closet` each carried. One token store,
  `~/.config/google-oauth/`, instead of three lookup orders, two of which read
  from a sibling repo's working directory.
