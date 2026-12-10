package files

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// migrations are applied in order, once each. Never edit a shipped entry;
// append a new one.
var migrations = []string{
	`CREATE TABLE files (
		id uuid PRIMARY KEY,
		namespace uuid NOT NULL,
		name text NOT NULL,
		password_hash text,
		current_version integer NOT NULL,
		created_at timestamptz NOT NULL,
		updated_at timestamptz NOT NULL,
		deleted_at timestamptz
	);
	CREATE UNIQUE INDEX files_live_path ON files (namespace, name) WHERE deleted_at IS NULL;
	CREATE INDEX files_updated ON files (updated_at DESC);
	CREATE INDEX files_deleted ON files (deleted_at) WHERE deleted_at IS NOT NULL;
	CREATE TABLE versions (
		file_id uuid NOT NULL REFERENCES files (id) ON DELETE CASCADE,
		number integer NOT NULL,
		blob_key text NOT NULL,
		size bigint NOT NULL,
		content_type text NOT NULL,
		sha256 text NOT NULL,
		created_at timestamptz NOT NULL,
		created_by text,
		note text,
		superseded_at timestamptz,
		PRIMARY KEY (file_id, number)
	);
	CREATE INDEX versions_blob ON versions (blob_key);
	CREATE INDEX versions_superseded ON versions (superseded_at) WHERE superseded_at IS NOT NULL;`,
	// Emails (or "@domain" entries) allowed to open a file after signing in
	// with Hack Club Auth. Empty means no email restriction.
	`ALTER TABLE files ADD COLUMN allowed_emails text[] NOT NULL DEFAULT '{}';`,
	// Audit log of access to restricted files. No foreign key: the trail
	// outlives the file, so name and namespace are copied in.
	`CREATE TABLE access_events (
		id bigserial PRIMARY KEY,
		at timestamptz NOT NULL,
		file_id uuid,
		namespace uuid,
		name text NOT NULL DEFAULT '',
		version integer NOT NULL DEFAULT 0,
		event text NOT NULL,
		via text NOT NULL DEFAULT '',
		email text NOT NULL DEFAULT '',
		ip text NOT NULL DEFAULT '',
		country text NOT NULL DEFAULT '',
		user_agent text NOT NULL DEFAULT '',
		referer text NOT NULL DEFAULT '',
		remote_addr text NOT NULL DEFAULT '',
		forwarded_for text NOT NULL DEFAULT '',
		status integer NOT NULL DEFAULT 0
	);
	CREATE INDEX access_events_file ON access_events (file_id, id DESC);`,
	// Single-use upload links handed out by create_upload_url. The link,
	// not the request, decides where the file goes and who can open it.
	`CREATE TABLE upload_links (
		id uuid PRIMARY KEY,
		namespace uuid,
		name text NOT NULL DEFAULT '',
		file_id uuid,
		password_hash text,
		allowed_emails text[] NOT NULL DEFAULT '{}',
		client text NOT NULL DEFAULT '',
		created_at timestamptz NOT NULL,
		expires_at timestamptz NOT NULL,
		used_at timestamptz
	);
	CREATE INDEX upload_links_expires ON upload_links (expires_at);`,
	// A replace link can name the version it expects to replace.
	`ALTER TABLE upload_links ADD COLUMN expected_version integer NOT NULL DEFAULT 0;`,
	// Every file served, public or restricted, with the byte range sent, so
	// podcast and video listening can be reconstructed. Like access_events,
	// no foreign key: the log outlives the file.
	`CREATE TABLE file_requests (
		id bigserial PRIMARY KEY,
		at timestamptz NOT NULL,
		file_id uuid,
		namespace uuid,
		name text NOT NULL DEFAULT '',
		version integer NOT NULL DEFAULT 0,
		method text NOT NULL DEFAULT '',
		status integer NOT NULL DEFAULT 0,
		range_start bigint NOT NULL DEFAULT 0,
		bytes_sent bigint NOT NULL DEFAULT 0,
		size bigint NOT NULL DEFAULT 0,
		ip text NOT NULL DEFAULT '',
		country text NOT NULL DEFAULT '',
		user_agent text NOT NULL DEFAULT '',
		referer text NOT NULL DEFAULT '',
		duration_ms integer NOT NULL DEFAULT 0
	);
	CREATE INDEX file_requests_file ON file_requests (file_id, id DESC);
	CREATE INDEX file_requests_namespace ON file_requests (namespace, id DESC);`,
	// Chunked upload completion runs in the background so proxy timeouts do
	// not abort multi-gigabyte joins; result_file_id lets retries return the
	// finished file.
	`ALTER TABLE upload_links ADD COLUMN result_file_id uuid REFERENCES files (id) ON DELETE SET NULL;`,
	`ALTER TABLE files ADD COLUMN expires_at timestamptz;
 ALTER TABLE upload_links ADD COLUMN file_expires_at timestamptz;
 CREATE INDEX files_expires ON files (expires_at) WHERE deleted_at IS NULL AND expires_at IS NOT NULL;`,
	// Content-addressed storage. Every object versions can reference has a
	// blobs row; new content lives at blobs/sha256/<hex> and is shared by
	// every version with those bytes. The foreign key means a blob row can
	// only go once no version references it. Existing random keys are
	// recorded as they are; migrate-blobs moves them to content keys and
	// records each move in blob_migrations, which keeps the old object until
	// cleanup-legacy-blobs removes it.
	`CREATE TABLE blobs (
	key text PRIMARY KEY,
	sha256 text NOT NULL,
	size bigint NOT NULL,
	created_at timestamptz NOT NULL
 );
 INSERT INTO blobs (key, sha256, size, created_at)
	SELECT DISTINCT ON (blob_key) blob_key, sha256, size, created_at FROM versions ORDER BY blob_key, created_at;
 ALTER TABLE versions ADD CONSTRAINT versions_blob_key_fkey FOREIGN KEY (blob_key) REFERENCES blobs (key);
 CREATE INDEX blobs_created ON blobs (created_at);
 CREATE TABLE blob_migrations (
	old_key text PRIMARY KEY,
	new_key text NOT NULL,
	sha256 text NOT NULL,
	size bigint NOT NULL,
	migrated_at timestamptz NOT NULL,
	cleaned_at timestamptz
 );`,
	`ALTER TABLE upload_links ADD COLUMN content_type text NOT NULL DEFAULT '';`,
	// Multi-user support: users with roles (super_admin, admin, user) and
	// token_version for instant stateless token revocation, plus optional
	// file/upload-link ownership.
	`CREATE TABLE users (
		id uuid PRIMARY KEY,
		email text NOT NULL,
		name text NOT NULL DEFAULT '',
		role text NOT NULL CHECK (role IN ('super_admin', 'admin', 'user')),
		token_version integer NOT NULL DEFAULT 1,
		active boolean NOT NULL DEFAULT true,
		created_at timestamptz NOT NULL,
		updated_at timestamptz NOT NULL,
		created_by text NOT NULL DEFAULT ''
	);
	CREATE UNIQUE INDEX users_email_lower ON users (lower(email));
	ALTER TABLE files ADD COLUMN owner_user_id uuid REFERENCES users (id) ON DELETE SET NULL;
	ALTER TABLE upload_links ADD COLUMN owner_user_id uuid REFERENCES users (id) ON DELETE SET NULL;
	CREATE INDEX files_owner ON files (owner_user_id) WHERE owner_user_id IS NOT NULL;`,
}

func migrate(ctx context.Context, pool *pgxpool.Pool) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		// Serialize concurrent starts (e.g. a rolling deploy).
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7316843921)`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
			return err
		}
		var applied int
		if err := tx.QueryRow(ctx, `SELECT COALESCE(max(version), 0) FROM schema_migrations`).Scan(&applied); err != nil {
			return err
		}
		for i := applied; i < len(migrations); i++ {
			if _, err := tx.Exec(ctx, migrations[i]); err != nil {
				return fmt.Errorf("migration %d: %w", i+1, err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, i+1); err != nil {
				return err
			}
		}
		return nil
	})
}
