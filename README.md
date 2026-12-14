# file-share

A personal file host with an MCP server, in the spirit of
[cdn.hackclub.com](https://github.com/hackclub/cdn). Upload, replace, rename, delete, restore,
roll back and password-protect files from any MCP client (Claude, Codex, …), `curl`, or a
script. Every file gets a public URL:

```
https://files.zachlatta.com/<namespace-uuid>/<name>
```

- **Unguessable URLs.** Each upload gets a fresh random UUIDv4 namespace unless you pass an
  existing one (its UUID or URL), so you can group files (a tiny static site, a folder of photos)
  under one prefix. A namespace that holds no file is refused, so you cannot pick a guessable one.
  There is no index or listing anywhere public.
- **Version history.** Replacing a file keeps its URL and adds a version. Older versions stay
  readable and can be rolled back.
- **Recoverable deletes.** Deleted files and replaced versions are kept for `RETENTION_DAYS`
  (default 30), during which `restore_file` / `rollback_file` bring them back. An hourly job
  then purges them. `purge_file` destroys a file immediately, for things uploaded by mistake.
- **Recoverable expiry.** Set `expires_at` (RFC 3339) or `expires_in_days` (positive whole
  days) on `upload_file`, `create_upload_url`, or POST `/api/files`. These options are
  mutually exclusive; days are resolved when settings are accepted, including when a link
  is created. The hourly purge soft-deletes due files and records an `expired` audit event,
  even for public files. The normal retention window starts at soft deletion. Restoring
  clears a passed expiry and preserves a future one. Use `set_expiry` or PATCH `/api/files/<id>`
  to change expiry; `expires_at: null` clears it, while PATCH omission preserves it. Replacement
  uploads preserve expiry; replacement links reject expiry options, so update it separately.
  Get/list metadata and the authenticated admin file table show `expires_at`.
- **Share with specific people.** Restrict a file to email addresses (or `@domain.com` for a
  whole domain). Visitors click **Sign in with Hack Club**, log in with
  [Hack Club Auth](https://auth.hackclub.com), and only a verified email on the list opens the
  file. The sign-in is remembered for 30 days per namespace, and every request checks the
  file's current list, so removing someone takes effect immediately. This is the preferred way
  to share privately.
- **Passwords.** Per-file passwords (bcrypt), for people without a Hack Club account. Visitors
  get a password page, and the unlock cookie is bound to the current password, so changing it
  locks out old sessions. Scripts can use `?password=` or HTTP Basic auth. If a file has both a
  password and allowed emails, either one opens it. Every wrong password, however it is sent,
  is delayed, logged and counted: after 20 wrong guesses at one file in 15 minutes, password
  attempts on it get `429` until the window ends. Visitors who already unlocked it keep access.
- **Audit log and admin dashboard.** Every access to a password- or email-protected file is
  recorded: views (and how access was granted), visitors turned away at the gate, wrong
  passwords, and Hack Club sign-ins, with IP, country, user agent, referrer (query string
  removed, and cut to `/upload/` or `/download/` when it is a signed link, so no link token is
  stored) and the signed-in email. Signed download URLs for protected files are logged too.
  Public views are not logged; automatic expiry is logged for every file. Browse it at `/admin` after signing in with `ADMIN_TOKEN`, or
  ask an agent through `get_access_log`. The log outlives purged files.
- **Upload links, no secret.** `create_upload_url` returns a one-off signed URL, so an MCP
  client can upload a local or large file with plain `curl` and never holds `MCP_SECRET` or
  base64s big files through a chat message. The link fixes the name (optional: omit it to use
  the uploaded file's name), namespace, password and allowed emails; the upload only sends the
  bytes. It can also fix the stored `content_type` (checked as a MIME type), which then wins over
  the type curl sends; without one the type is detected from the name and bytes. It works once:
  a second upload returns `410 Gone`. If the upload response was lost,
  query `GET <upload_url>?status` before retrying. A failed upload releases the link for a retry.
  The expiry is a deadline to start (default 60 minutes, max 24 hours).
  Once a part is stored, the upload stays valid until 24 hours after the latest stored part. Proxies cap request
  bodies (Cloudflare rejects bodies over 100 MB) and time out slow single-stream uploads, so
  files over 20 MiB go up in parts: `PUT <url>?part=1..N` (each part 20 MiB or less; a part
  that would take the stored parts past the per-file limit is refused with `413` and not kept), then poll
  `POST <url>?complete=N` (plus `&name=` if the link has no name), which assembles the parts in
  the background and returns `202 Accepted` (`{"status":"assembling"}`) if still running after
  60 seconds, then `201 Created` (or `200 OK` when replacing) with the file JSON once done. The
  tool returns a ready-made `curl_chunked` script (requires curl, split and jq) with retries and completion polling.
  Rerun it after interruption: it queries `GET <upload_url>?status` and skips stored parts
  whose sizes match. Status returns `{parts:[{n,size}],state:"pending|assembling|done",file?:...,verify?:...}`
  without consuming the link; completed links return the resulting file until hourly cleanup
  removes them, only after the start deadline and at least 24 hours after the upload
  was claimed for completion. Use the same local
  file when resuming: matching sizes do not verify matching content. Pass
  `local_path` and both commands name your file, so they run as is; without it they use a
  `./LOCAL_FILE` placeholder. All unfinished parts are retained until 24 hours after the latest part.
  `create_download_url` does the same for downloads, including old versions, password-protected
  files and deleted files.

## MCP tools

| Area | Tools |
| --- | --- |
| Upload | `upload_file` (text, base64 or `source_url`), `create_upload_url`, `replace_file` |
| Read | `read_file`, `create_download_url`, `get_file`, `list_files`, `list_versions`, `get_access_log`, `get_request_log`, `get_listening`, `get_stats` |
| History | `rollback_file`, `delete_file`, `restore_file`, `purge_file` |
| Manage | `rename_file`, `set_expiry`, `set_allowed_emails`, `set_password`, `remove_password` |

Tools accept a file by ID, public URL, or `namespace/name`, passed as `file`. The names agents
tend to guess also work: `id` or `url` for `file`, and `namespace` plus `name` (except on
`create_upload_url` and `upload_file`, where those name a new file). They go through the same
lookup as `file`, and two arguments naming different files are refused. `list_files` takes `q`
for `query`, and the upload tools take `filename` for `name`.

`upload_file` and `replace_file` take exactly one content source. An empty `content_text` or
`content_base64` is a source: it makes an empty file (such as a `.nojekyll` placeholder) or blanks
an existing one. An empty request body does the same on the HTTP API.

### Upload a local file

1. With a connected MCP client, call `create_upload_url` with the `local_path` on the machine
   that will run curl. Pass `name` to choose the file's name and `allowed_emails` to share with
   specific people. With neither an email list nor a password, anyone with the file URL can open it.
2. Check the file size against `max_upload_bytes` (also in `get_stats`, where it is available
   before packaging the file). Run the returned `curl` up to `max_single_request_bytes`
   (20 MiB) or `curl_chunked` above that threshold. Both use the same per-file limit.
   Keep the grant and the commands that contain it private.
3. Use the upload response's `url`, `sha256`, `version`, `content_type`, and access settings
   to verify the result. Compare the checksum with your local bytes, then run the response's
   `verify.command`: a one-line curl that fetches the file URL anonymously and prints the
   status and content type, plus the body's SHA-256 for a public file up to 25 MiB. It
   should print `verify.expected_status`: `200` for a public file, `206` for the first-KiB
   range GET it uses on a larger public file, or `401` for a file with a password or
   `allowed_emails`. The grant carries `verify` too (its `command` is empty until the name is
   known), and so does `GET <upload_url>?status` once done. The grant's `url` is the planned
   file URL, so wait for upload completion before sharing it.
4. Fetch file and `create_download_url` links with curl, or set a User-Agent. Cloudflare
   answers HTTP 403 to Python's default `Python-urllib` agent before the request reaches the
   service.

For a local replacement, run `get_file` before editing and pass `file` and the version you
built on as `expected_version` to `create_upload_url`. The replacement keeps the URL and
access settings. On a version conflict, re-read the current version and rebuild your changes
on it before requesting another grant.

## Authentication

This is the same design as the personal data warehouse:

- **MCP clients use OAuth 2.1.** The server supports dynamic client registration and S256 PKCE.
  The authorize page asks for a client name and for the server's pre-shared `MCP_SECRET`. Client
  IDs, codes, access tokens (24 h) and refresh tokens (1 year) are HMAC-signed with the secret,
  so auth needs no database. Rotating `MCP_SECRET` revokes everything. The secret field is a
  masked text input, not a password field, so browsers and password managers do not save it or
  autofill it: uploaded HTML runs on this origin, and a credential saved for the origin could
  be filled into an uploaded page.
- **Scripts use a static bearer:** `Authorization: Bearer <client_name>:<MCP_SECRET>`. It works
  on the HTTP API and on `/mcp`, so a script can call any tool with one JSON-RPC request and
  no OAuth flow (see below).
- **Signed upload and download URLs** carry their own expiring HMAC grant. An upload URL
  points at a single-use `upload_links` row that holds the link's settings and is claimed
  atomically, so it can be used once.
- **Visitors to email-restricted files** sign in with Hack Club Auth (OpenID Connect,
  `openid email` scopes). The server exchanges the code with its client secret, reads the
  verified email from the userinfo endpoint, and stores it in an HMAC-signed, HttpOnly cookie
  scoped to that file's namespace. The OAuth `state` is signed and bound to the browser by a
  short-lived cookie, and it can only return to a `/<namespace>/…` path.

- **The password and sign-in pages** take what a visitor types, and uploaded HTML runs on this
  origin, so they send `Cross-Origin-Opener-Policy: same-origin` (an uploaded page that opens
  them loses its handle) and a CSP that allows only their one inline style (by hash) and a
  form posted back to this origin: no script, framing or `<base>`. The OAuth authorize page
  gets the same CSP, with the origin of the request's validated `redirect_uri` added to
  `form-action` (browsers check it on the redirect after the form posts; for a loopback client
  the port can differ from the registered one), and no COOP, because MCP
  connectors open it in a popup and need `window.opener`.

- **The admin dashboard** (`/admin`) takes `ADMIN_TOKEN`, which is separate from `MCP_SECRET`
  and only reads the audit log. The page keeps the token in memory and sends it as a bearer
  header to `/api/admin/*`; it never sets a cookie or uses web storage, because uploaded HTML
  runs on this origin. Its token field is masked text, not a password field, for the same
  reason, so the browser does not save the token either. `Cross-Origin-Opener-Policy:
  same-origin` and `frame-ancestors 'none'` stop an uploaded page from opening or framing
  the dashboard. Reloading signs you out.

## HTTP API

```sh
AUTH="Authorization: Bearer laptop:$MCP_SECRET"
curl -H "$AUTH" -F file=@photo.jpg https://files.zachlatta.com/api/files             # upload
curl -H "$AUTH" --data-binary @notes.md "https://files.zachlatta.com/api/files?name=notes.md&namespace=<uuid>&password=pw"
curl -H "$AUTH" -F file=@plan.pdf --form-string emails=zach@hackclub.com,@hackclub.com https://files.zachlatta.com/api/files  # share with people
curl -H "$AUTH" -X PUT --data-binary @v2.jpg https://files.zachlatta.com/api/files/<id>/content   # replace
curl -H "$AUTH" -X PUT --data-binary @v2.jpg "https://files.zachlatta.com/api/files/<id>/content?expected_version=1"  # replace only if still v1, else 409
curl -H "$AUTH" -o out.jpg "https://files.zachlatta.com/api/files/<id>/content?version=1"  # exact bytes, even restricted or deleted
curl -H "$AUTH" -X PATCH -d '{"allowed_emails":["max@hackclub.com"],"password":""}' https://files.zachlatta.com/api/files/<id>  # who can open it; "" removes the password, [] makes it public; also "name"
curl -H "$AUTH" -X PATCH -d '{"expires_in_days":30}' https://files.zachlatta.com/api/files/<id>  # expire in 30 days; {"expires_at":null} clears
curl -H "$AUTH" https://files.zachlatta.com/api/files/<id>/versions                    # history
curl -H "$AUTH" -X POST "https://files.zachlatta.com/api/files/<id>/rollback?version=1"  # roll back
curl -H "$AUTH" "https://files.zachlatta.com/api/files?q=photo&deleted=false"         # list
curl -H "$AUTH" -X DELETE https://files.zachlatta.com/api/files/<id>                  # delete
curl -H "$AUTH" -X POST https://files.zachlatta.com/api/files/<id>/restore            # restore
```

POST expiry options are query parameters for raw bytes or multipart form fields. PATCH accepts
them as JSON fields. Expiry may be in the past; deletion happens on the next purge.

`<id>` may also be the URL-escaped `namespace%2Fname`. Any MCP tool works from a shell with the
same bearer, as a single stateless JSON-RPC call:

```sh
curl -sS -H "$AUTH" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' https://files.zachlatta.com/mcp \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_access_log","arguments":{"limit":20}}}' \
  | jq .result.structuredContent
```

`/api/files` is a single-request upload endpoint (capped at 100 MB through Cloudflare and bound
by the origin proxy's request read timeout). Use a signed upload URL (`create_upload_url`) with
`curl_chunked` for anything over 20 MiB. Agents connected over MCP should use `create_upload_url`
instead of this API, so they never need the secret.

## Serving

- `GET /<ns>/<name>` serves the current version with range requests, ETags and
  `Content-Disposition: inline`. Add `?download` to get an attachment instead.
- Every response has `no-transform` in `Cache-Control`, added to whatever the handler set by
  one wrapper around the whole server. A proxy may then not alter it: Cloudflare Web Analytics
  otherwise injects its beacon into HTML, so served bytes (including `206` and `304`, signed
  download URLs and the API) would no longer match the stored SHA-256, and a third-party script
  would sit in the pages that take passwords, Hack Club sign-ins, the admin token and the OAuth
  secret token.
- `GET /<ns>/` serves `index.html` if the namespace has one.
- A file miss returns `404` with `Cache-Control: no-store, no-transform` so caches that honor origin headers
  can pick up a subsequent upload or restore at the same URL.
- **Markdown opens as a readable page in a browser, and stays a file everywhere else.** A file
  stored as `text/markdown`, or as `text/plain` with a `.md`/`.markdown` name, is rendered like a
  GitHub Gist (GitHub-flavored Markdown: tables, task lists, footnotes; light and dark theme)
  when a browser navigates to it (`Sec-Fetch-Dest: document`). A client that sends no fetch
  metadata gets the page only if its `Accept` gives `text/html` a strictly higher q than
  `text/markdown`, `text/plain` and the stored type (counting `text/*` and `*/*`), so
  `curl -H 'Accept: text/html'` and link-preview bots that prefer HTML get HTML too, while
  `Accept: */*` or `text/markdown, text/html;q=0.5` get the bytes. Default `curl`, `wget`, most HTTP libraries,
  `fetch()`, iframes and range requests get the exact stored bytes and Content-Type as before.
  The page header has **Raw** (`?raw=1`, the bytes inline) and **Download** (`?download=1`)
  links; if the page was opened with `?password=`, the links carry it over. Both forms send
  `Vary: Accept, Sec-Fetch-Dest`; the page is `Cache-Control: private, no-store, no-transform` and the bytes
  `private, no-cache, no-transform`, so no shared cache (Cloudflare ignores `Vary`) mixes them, and Markdown
  is not cached at the edge. Each page view reads the file and renders it again.
  The stored charset is honoured (for example `iso-8859-1`, `windows-1252`); no charset means
  UTF-8. Files whose bytes are not valid in that charset, whose charset is unknown, or that
  are over 512 KB are served raw. Raw HTML in the Markdown is dropped and the output is
  sanitized (bluemonday); the page has a strict CSP with no script. Relative links and images
  resolve next to the file. The page goes through the same password, Hack Club sign-in and
  audit checks as the file.
- In single-user mode (`SINGLE_USER_MODE=true`), HTML is served as an ordinary page so
  owner-uploaded sites and maps work fully (a CSP sandbox disables Cache Storage and broke a
  MapLibre map). This is safe because only the owner can upload, OAuth and the API never use
  ambient cookies, and password cookies are HttpOnly. In multi-user mode
  (`SINGLE_USER_MODE=false`), active content (`text/html`, `application/xhtml+xml`,
  `image/svg+xml`, `text/xml`, `application/xml`, and `*+xml`) is served with
  `Content-Security-Policy: sandbox allow-scripts allow-forms allow-popups` (opaque origin,
  no `allow-same-origin`) and `Cross-Origin-Opener-Policy: same-origin` unless the file is
  owned by an active `super_admin` user; files with `NULL` owner (deleted users or root
  `MCP_SECRET` uploads) also remain sandboxed.

## Request log and listening

- Every file served from `/<ns>/<name>` adds a row to `file_requests`: time, method, status,
  the first byte sent and how many bytes actually went out, the file size, IP, country, user
  agent, referrer and duration. Query strings are never stored and referrers lose theirs, along
  with the token of any `/upload/` or `/download/` link.
- Audio and video are sent with `Cache-Control: private, no-cache, no-transform`, so Cloudflare does not
  cache them and every range request a podcast player makes reaches the log.
- `get_listening` (MCP) and `/admin` (Listening) merge each listener's byte ranges (a listener
  is one IP and user agent) into coverage per slice of the file. For a constant-bitrate MP3 a
  slice of bytes is the same slice of time, so this shows which sections were streamed. A
  player that downloads a whole episode shows full coverage whether or not it was played;
  no server can see playback inside a downloaded file.

## Storage

- **PostgreSQL** holds metadata (`files`, `versions`, `blobs`) and the logs (`access_events`,
  `file_requests`). Migrations run at
  startup.
- **S3-compatible object storage** holds bytes, addressed by content. Every version's bytes
  live at `blobs/sha256/<hex>`, so identical bytes are stored once however many files,
  versions and namespaces hold them. An upload streams to a unique `staging/` key while it is
  hashed; then, in the transaction that records the version, the server keeps the existing
  object if that content is already stored, or copies the staged bytes to the content key
  (server-side, multipart above 5 GiB). The staged copy is then deleted. No key is ever
  overwritten. Rollback reuses the old version's object.
- **Each version is a reference to its blob.** A blob is deleted only once no version
  references it, so a blob shared by a file that expires in 15 days and one that expires in
  30 days lives until the second one is purged. A `blobs` table records every object, and a
  foreign key from `versions` stops a referenced blob row from being removed. Uploads and
  deletes of the same blob take a per-key PostgreSQL advisory lock that an upload holds until
  its version is committed, so a purge never deletes bytes an upload has just decided to
  reuse; if the purge wins, the upload stores the bytes again from its staged copy.
- If a delete fails (storage down), or a server stops mid-upload, the hourly purge deletes
  unreferenced blobs and staged uploads once they are over 24 hours old. Object-store
  versioning is not needed, so this works on Garage, MinIO, R2 or S3. Addressing is
  path-style.

### Migrating older objects

Objects stored before content addressing sit at random `blobs/<uuid>` keys, one per version.
They keep working as they are. To move them to content keys while the server runs:

```sh
file-share migrate-blobs -dry-run -verify  # read-only: counts, bytes, savings, bad objects
file-share migrate-blobs -limit 1          # move one object first and check it
file-share migrate-blobs                   # move the rest; safe to stop and rerun
file-share cleanup-legacy-blobs            # read-only: what cleanup would delete
file-share cleanup-legacy-blobs -confirm   # delete the old objects
```

Each command reads the same environment as the server and prints a JSON report. A dry run
opens PostgreSQL in read-only transactions without running migrations, and wraps the bucket
so writes fail. A real run hashes each old object, skips any whose bytes do not match the
recorded size and SHA-256 (or that are missing), copies it to its content key unless that
content is already stored, re-reads and checks the copy, and only then repoints its versions
in one transaction. Each object commits on its own, so an interrupted run can simply be
started again. Old objects stay in place as copies until `cleanup-legacy-blobs -confirm`
deletes them; if a file is purged first, its old objects go with its content, so `purge_file`
still destroys the bytes. `-limit` counts moved objects, so bad objects never stall a batch.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `MCP_SECRET` | required, 24+ chars | OAuth authorize secret and static API bearer |
| `PUBLIC_URL` | `http://<ADDR>` | Public origin; https unless loopback |
| `ADDR` | `127.0.0.1:8080` (`0.0.0.0:8080` in Docker) | Listen address |
| `DATABASE_URL` | required | PostgreSQL URL |
| `S3_ENDPOINT` | required | e.g. `http://garage.internal:3900` |
| `S3_REGION` | `us-east-1` | SigV4 region |
| `S3_BUCKET`, `S3_ACCESS_KEY`, `S3_SECRET_KEY` | required | Bucket and credentials |
| `RETENTION_DAYS` | `30` | How long deleted files and replaced versions are kept |
| `MAX_UPLOAD_MB` | `5120` | Per-file limit |
| `SOURCE_COMMIT` | `dev` | Version on `/healthz` (Coolify sets it) |
| `HCA_CLIENT_ID`, `HCA_CLIENT_SECRET` | unset (email restriction off) | Hack Club Auth app credentials; its redirect URI must be `PUBLIC_URL/oauth/callback` |
| `HCA_URL` | `https://auth.hackclub.com` | Hack Club Auth origin |
| `ADMIN_TOKEN` | unset (dashboard off in single-user mode) | 24+ chars, different from `MCP_SECRET`; unlocks `/admin` as root admin |
| `CLIENT_IP_HEADER` | unset (socket address) | Trusted proxy header with the visitor IP, e.g. `CF-Connecting-IP` behind Cloudflare. Only set it if the origin can't be reached except through that proxy, since anyone else can forge it |
| `SINGLE_USER_MODE` | `true` | Restricts the instance to a single owner (`MCP_SECRET` / `ADMIN_TOKEN` only). Set `false` to enable multi-user mode |
| `SUPER_USER_EMAIL` | unset (required when `SINGLE_USER_MODE=false`) | Email address bootstrapped as the sole `super_admin` in multi-user mode |

### Multi-user mode

By default (`SINGLE_USER_MODE=true`), an instance serves a single owner via `MCP_SECRET` and
(optionally) `ADMIN_TOKEN`. Set `SINGLE_USER_MODE=false` and `SUPER_USER_EMAIL=you@example.com`
to enable multi-user mode:

- **Roles:** `super_admin` (bootstrapped from `SUPER_USER_EMAIL`) can add/manage `admin` and
  `user` accounts; `admin` can add/manage regular `user` accounts; `user` can upload and manage
  only their own files and namespaces.
- **Stateless user tokens:** each user receives an HMAC-signed secret token (`user_secret`).
  In `/admin`, the token is shown once on creation or rotation. In MCP (`create_user` and
  `rotate_user_token`), no secret is placed in tool output; instead, the tool returns a
  single-use `token_url` (`GET /api/user-token/{reveal}`, valid for 10 minutes, returning
  `text/plain` with `Cache-Control: no-store`) and a `save_command` to write the token to a
  `0600` file directly. Rotating a token or disabling/deleting a user bumps or invalidates
  their `token_version` / `active` state, revoking their token, OAuth sessions, and any
  unredeemed reveal link immediately. Users authenticate on `/oauth/authorize` or via
  `Authorization: Bearer <client>:<token>`.
- **Management surfaces:** `super_admin` and `admin` users can manage accounts from `/admin`
  (signing in with `ADMIN_TOKEN` or their own admin user token, held in page memory only) or
  through the MCP tools `list_users`, `create_user`, `update_user`, `rotate_user_token`, and
  `delete_user`.

`source_url` uploads refuse private, loopback, link-local and CGNAT/tailnet addresses, so a
public file can never be made from something only the server can reach.

## Development

```sh
make dev-env    # .env from .env.example, with a fresh MCP_SECRET
make dev-deps   # PostgreSQL and Garage on loopback (compose.dev.yaml)
make test       # gofmt check, go vet, go test -race ./...
make run
```

`paseo.json` sets up the same thing for Paseo: a new worktree copies `.env` from the main
checkout (or runs `make dev-env`), and the `serve` script starts the dependencies and the server
on the port Paseo assigns.

Tests use real PostgreSQL. Set `FILE_SHARE_TEST_DATABASE_URL`, or have `initdb`/`pg_ctl` on the
machine and the tests start a throwaway cluster. CI uses a Postgres service container. S3 is
tested against an in-process fake (gofakes3). Set `FILE_SHARE_TEST_S3_ENDPOINT`, `_BUCKET`,
`_REGION`, `_ACCESS_KEY` and `_SECRET_KEY` to also run the storage contract against a real
bucket.

## Deployment

The `Dockerfile` builds a static binary on Alpine with a `/healthz` check. `/healthz` always
returns 200, so a brief object-store outage never causes restart loops. When storage is
unreachable, `status` is `degraded` and `storage` names the failed part and a coarse cause
(for example `object store: connection refused`, `postgres: timed out`); otherwise both are
`ok`. `/healthz` is public, so the full error, with addresses and the bucket name, goes only to
the server log (`health check failed`).
The container is stateless; mount nothing.
