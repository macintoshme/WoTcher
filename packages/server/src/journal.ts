import { createHash } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { KeyPair } from '@wotcher/protocol';
import { leafHash, merkleProof, merkleRoot, type ProofNode } from './merkle.js';
import { signCheckpoint } from './checkpoint.js';
import { audit } from './db.js';

/** One accepted artifact, exactly as stored (05: journal row). */
export interface JournalRow {
  seq: number;
  kind: 'snapshot' | 'message';
  handle: string | null;
  slot: number | null;
  signer_key_id: string;
  artifact: string;
  artifact_hash: string;
  ingested_at: number;
}

export interface AppendResult {
  seq: number;
  inclusion_proof: { index: number; size: number; path: ProofNode[] };
  checkpoint: string; // signed checkpoint covering the new size
}

/**
 * Append-only journal + Merkle tree + checkpoints (05). One checkpoint is
 * signed per append: at this scale signing is microseconds, and "the newest
 * thing the server attests" should never lag the journal.
 *
 * The in-memory leaf list is a CACHE: `auditJournal` recomputes roots from
 * the table, which is what catches deletion/reordering after a restart.
 */
/** Read every journal row, in order (verify-on-read consumers). */
export function journalRows(db: DatabaseSync): JournalRow[] {
  return db.prepare('SELECT * FROM journal ORDER BY seq').all() as unknown as JournalRow[];
}

export class Journal {
  private leaves: string[] = [];

  constructor(
    private readonly db: DatabaseSync,
    private readonly serviceKey: KeyPair
  ) {
    this.reload();
  }

  reload(): void {
    const rows = this.db
      .prepare('SELECT seq, artifact_hash FROM journal ORDER BY seq')
      .all() as unknown as { seq: number; artifact_hash: string }[];
    this.leaves = rows.map((r, i) => {
      if (r.seq !== i + 1) {
        throw new Error(`journal gap/corruption: seq ${r.seq} at position ${i + 1}`);
      }
      return leafHash(r.seq, r.artifact_hash);
    });
  }

  get size(): number {
    return this.leaves.length;
  }

  currentRoot(): string {
    return merkleRoot(this.leaves);
  }

  append(entry: {
    kind: 'snapshot' | 'message';
    handle: string | null;
    slot: number | null;
    signerKeyId: string;
    artifactText: string;
  }): AppendResult {
    const ingestedAt = Math.floor(Date.now() / 1000);
    const artifactHash = createHash('sha256').update(entry.artifactText, 'utf8').digest('hex');

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const info = this.db
        .prepare(
          'INSERT INTO journal (kind, handle, slot, signer_key_id, artifact, artifact_hash, ingested_at) VALUES (?,?,?,?,?,?,?)'
        )
        .run(
          entry.kind,
          entry.handle,
          entry.slot,
          entry.signerKeyId,
          entry.artifactText,
          artifactHash,
          ingestedAt
        );
      const seq = Number(info.lastInsertRowid);
      if (seq !== this.leaves.length + 1) {
        throw new Error(`journal seq drift: table says ${seq}, memory says ${this.leaves.length + 1}`);
      }
      this.leaves.push(leafHash(seq, artifactHash));

      const size = this.leaves.length;
      const root = merkleRoot(this.leaves);
      const cpText = signCheckpoint(
        { v: 1, typ: 'checkpoint', iss: this.serviceKey.keyId, size, root, time: ingestedAt },
        this.serviceKey
      );
      this.db
        .prepare('INSERT INTO checkpoints (size, root, signed_at, artifact) VALUES (?,?,?,?)')
        .run(size, root, ingestedAt, cpText);
      this.db.exec('COMMIT');

      audit(this.db, 'system', 'journal.append', { seq, kind: entry.kind, key: entry.signerKeyId });
      return {
        seq,
        inclusion_proof: { index: seq, size, path: merkleProof(this.leaves, seq) },
        checkpoint: cpText,
      };
    } catch (e) {
      this.db.exec('ROLLBACK');
      throw e;
    }
  }

  rows(): JournalRow[] {
    return journalRows(this.db);
  }

  latestCheckpoint(): string | null {
    const row = this.db
      .prepare('SELECT artifact FROM checkpoints ORDER BY size DESC LIMIT 1')
      .get() as { artifact: string } | undefined;
    return row?.artifact ?? null;
  }

  /** Checkpoints stored for a given size (client audit: "does the tree still say this?"). */
  checkpointsSince(size: number, limit = 100): string[] {
    const rows = this.db
      .prepare('SELECT artifact FROM checkpoints WHERE size >= ? ORDER BY size ASC LIMIT ?')
      .all(size, limit) as unknown as { artifact: string }[];
    return rows.map((r) => r.artifact);
  }
}

/**
 * Re-verify the whole journal from bytes on disk (07: restored WoTchers
 * alarm on mismatch). Recomputes the Merkle root independently of the
 * leaf cache — deletions and reordering change the root even when every
 * surviving row is individually valid.
 */
export function auditJournal(
  db: DatabaseSync,
  verify: (row: JournalRow) => string | null
): { rows: number; invalid: { seq: number; reason: string }[]; rootMismatchAt: number | null } {
  const rows = db.prepare('SELECT * FROM journal ORDER BY seq').all() as unknown as JournalRow[];
  const invalid: { seq: number; reason: string }[] = [];
  const leaves: string[] = [];
  let rootMismatchAt: number | null = null;
  for (const row of rows) {
    const expectedHash = createHash('sha256').update(row.artifact, 'utf8').digest('hex');
    if (expectedHash !== row.artifact_hash) {
      invalid.push({ seq: row.seq, reason: 'artifact_hash mismatch (bytes edited under the hash)' });
    }
    const problem = verify(row);
    if (problem) invalid.push({ seq: row.seq, reason: problem });
    leaves.push(leafHash(row.seq, row.artifact_hash));
    const cp = db.prepare('SELECT root FROM checkpoints WHERE size = ?').get(row.seq) as
      | { root: string }
      | undefined;
    if (cp && cp.root !== merkleRoot(leaves)) {
      rootMismatchAt = rootMismatchAt ?? row.seq;
    }
    if (!cp && row.seq === rows.length) {
      // missing checkpoint for the newest size is itself tamper evidence
      rootMismatchAt = rootMismatchAt ?? row.seq;
    }
  }
  return { rows: rows.length, invalid, rootMismatchAt };
}
