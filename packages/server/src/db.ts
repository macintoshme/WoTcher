import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';

/**
 * Storage layout (05: "the mailbox the server can't forge into").
 *
 * The journal is the single source of truth: every accepted artifact, one
 * append-only row, `seq` monotonic (`log_seq`), Merkle-rooted. Current state
 * is DERIVED from it on read (verify-on-read, 03/07) — `handles` is a cache
 * for policy metadata (first-seen, exemptions, pauses) and pointer history,
 * never for slots: a rolled-back cache cannot resurrect or orphan anything.
 */
const SCHEMA_VERSION = 1;

const DDL = `
CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS journal (
  seq           INTEGER PRIMARY KEY,               -- log_seq, monotonic from 1
  kind          TEXT NOT NULL CHECK (kind IN ('snapshot','message')),
  handle        TEXT,                              -- snapshot: asserted by session token
  slot          INTEGER,                           -- snapshot: CAS-assigned slot
  signer_key_id TEXT NOT NULL,
  artifact      TEXT NOT NULL,                     -- canonical JSON, as accepted
  artifact_hash TEXT NOT NULL,                     -- sha256 hex over those bytes
  ingested_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS handles (
  handle              TEXT PRIMARY KEY,            -- normalized (D014)
  first_seen_at       INTEGER NOT NULL,            -- registration time (seasoning anchor)
  pointer_key_id      TEXT,                        -- latest signer; NULL until first publish (cache; journal is truth)
  prev_pointer_key_id TEXT,                        -- D013 key-change history
  pointer_changed_at  INTEGER,
  invite_exempt       INTEGER NOT NULL DEFAULT 0   -- Owner/Mod invite skips seasoning (D018)
  -- (no pause columns: vouch-spread pauses are signed governance acts in
  -- the journal — the transcript, never mutable columns; D022)
);

CREATE TABLE IF NOT EXISTS checkpoints (
  size      INTEGER PRIMARY KEY,                   -- journal size covered
  root      TEXT NOT NULL,                         -- hex Merkle root
  signed_at INTEGER NOT NULL,
  artifact  TEXT NOT NULL                          -- signed checkpoint, canonical JSON
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,                     -- sha256 of the opaque token
  chain_id   TEXT NOT NULL,                        -- lineage from one grant redemption
  handle     TEXT NOT NULL,
  origin     TEXT NOT NULL,
  key_claim  TEXT NOT NULL,                        -- key id the client claimed at exchange
  generation INTEGER NOT NULL,
  issued_at  INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  status     TEXT NOT NULL CHECK (status IN ('active','rotated','revoked'))
);
CREATE INDEX IF NOT EXISTS idx_sessions_chain ON sessions(chain_id);

CREATE TABLE IF NOT EXISTS used_grants (
  jti     TEXT PRIMARY KEY,                        -- single-use grants (07-A)
  used_at INTEGER NOT NULL
);

-- invite redemption ledger (D021). The journal holds the Owner's signed
-- create/revoke records (the durable truth); this table records that a
-- redemption *happened* so a code cannot be spent twice. Revoking clears
-- the row so a re-issue with the same code could work, but the journal
-- revoke record is what actually cuts the class.
CREATE TABLE IF NOT EXISTS invite_redemptions (
  code        TEXT PRIMARY KEY,
  handle      TEXT NOT NULL,
  redeemed_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
  seq    INTEGER PRIMARY KEY AUTOINCREMENT,
  at     INTEGER NOT NULL,
  actor  TEXT NOT NULL,                            -- key id / 'system' / 'admin'
  action TEXT NOT NULL,
  detail TEXT                                      -- JSON; key ids + hashed handles only
);
`;

export function openDb(storageDir: string): DatabaseSync {
  mkdirSync(storageDir, { recursive: true });
  const db = new DatabaseSync(join(storageDir, 'wotcher.sqlite'));
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA synchronous = FULL;'); // tamper-evidence is worthless without durable appends
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec(DDL);
  const cur = db.prepare('SELECT value FROM meta WHERE key = ?').get('db_version') as
    | { value: string }
    | undefined;
  if (!cur) {
    db.prepare('INSERT INTO meta (key, value) VALUES (?, ?)').run('db_version', String(SCHEMA_VERSION));
  } else if (cur.value !== String(SCHEMA_VERSION)) {
    throw new Error(`db_version ${cur.value} not supported (this build knows ${SCHEMA_VERSION})`);
  }
  return db;
}

export function getMeta(db: DatabaseSync, key: string): string | undefined {
  const row = db.prepare('SELECT value FROM meta WHERE key = ?').get(key) as
    | { value: string }
    | undefined;
  return row?.value;
}

export function setMeta(db: DatabaseSync, key: string, value: string): void {
  db.prepare(
    'INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
  ).run(key, value);
}

/** audit trail carries key ids and salted handle hashes — never raw handles (AGENTS/07) */
export function handleHash(db: DatabaseSync, handle: string): string {
  let salt = getMeta(db, 'audit_salt');
  if (!salt) {
    salt = crypto.randomUUID();
    setMeta(db, 'audit_salt', salt);
  }
  return `hh:${createHash('sha256').update(salt + '|' + handle).digest('hex').slice(0, 16)}`;
}

export function audit(db: DatabaseSync, actor: string, action: string, detail?: unknown): void {
  db.prepare('INSERT INTO audit (at, actor, action, detail) VALUES (?, ?, ?, ?)').run(
    Math.floor(Date.now() / 1000),
    actor,
    action,
    detail === undefined ? null : JSON.stringify(detail)
  );
}
