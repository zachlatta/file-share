# Repository guidelines

## Development workflow

- This is a Go repository. Keep code formatted with `gofmt`.
- Use test-driven development for every behavior change. Write or update a test first and
  confirm it fails for the expected reason. Then implement the smallest change that passes,
  and refactor with the tests green.
- `make test` (gofmt check, `go vet`, `go test -race ./...` against real PostgreSQL) is the full
  verification. Run it end to end before finishing, and also test the affected behavior by
  hand. Report both results.
- When asked to change an existing flow, replace it completely and remove the old code.

## Invariants

- Blobs are immutable. Never overwrite an object key. Bytes live at their content key
  (`blobs/sha256/<hex>`): new content is copied there once, and identical content and rollbacks
  reuse the existing key. Delete a blob only after no `versions` row references it, under its
  blob lock.
- Deletes are soft until the retention window passes. Only `Purge` (scheduled) and `PurgeFile`
  (explicit, `confirm=true`) destroy data.
- Namespaces are random UUIDv4s. Never add a public listing, directory index, or any endpoint
  that reveals namespaces or names without auth.
- Auth stays stateless and HMAC-signed with `MCP_SECRET`. Every token type carries a distinct
  `type`, and verification checks it.
- Auth must never depend on ambient cookies (uploaded HTML runs on this origin unsandboxed in single-user mode, and for active `super_admin`-owned files in multi-user mode). OAuth uses the typed secret, the API uses bearer tokens, password cookies stay HttpOnly and per-file, and Hack Club sign-in cookies stay HttpOnly, signed and per-namespace, with each file checking its own allow list on every request. In multi-user mode (`SINGLE_USER_MODE=false`), active content (`text/html`, `application/xhtml+xml`, `image/svg+xml`, `text/xml`, `application/xml`, `*+xml`) must be served with `Content-Security-Policy: sandbox allow-scripts allow-forms allow-popups` (no `allow-same-origin`) and `Cross-Origin-Opener-Policy: same-origin` unless owned by an active `super_admin` (`NULL`-owner files remain sandboxed). Only a `super_admin` principal (root included) may change the content of a file owned by a `super_admin` (`replace_file`, `create_upload_url` with `file`, `PUT /api/files/{id}/content`, `rollback_file` / `POST /api/files/{id}/rollback`, and signed upload-link completion of such a grant); admins keep read, metadata, delete, and restore. The admin dashboard holds its bearer token only in page memory and sends it as an `Authorization: Bearer` header, never a cookie or web storage: in single-user mode it accepts only the separate `ADMIN_TOKEN`; in multi-user mode it accepts `ADMIN_TOKEN` or a verified, active `admin`/`super_admin` `user_secret` token whose `token_version` matches the database.
- `source_url` fetching must keep refusing private, loopback, link-local and CGNAT addresses.
- Never log query strings, passwords, or `/upload/`, `/download/`, and `/api/user-token/` tokens. This includes the
  access audit log: it records how access was granted, never the secret, and strips query strings
  from referrers.
- Migrations are append-only: add a new entry and never edit a shipped one.

## Public repository safety

- Everything committed here is public. Never commit secrets, `.env`, credentials, personal data
  or private URLs.
- Before committing, review the complete diff and staged file list.

## Commits

- Commit finished, verified work to `main` and push. Never push failing work.
