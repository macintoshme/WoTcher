import { createHash } from 'node:crypto';

/**
 * Append-only Merkle tree over journal leaves (05: CT's trick, per-site).
 * RFC 6962 shapes: leaf = H(0x00 || seq_be64 || artifact_hash), inner =
 * H(0x01 || L || R), last leaf duplicated on odd counts. The (seq, hash)
 * pair commitment means moving an artifact to a different position changes
 * the root even if its bytes are identical.
 */
export interface ProofNode {
  hash: string; // hex
  side: 'left' | 'right';
}

const LEAF = 0x00;
const INNER = 0x01;

export function leafHash(seq: number, artifactHashHex: string): string {
  const h = createHash('sha256');
  h.update(Buffer.from([LEAF]));
  const seqBuf = Buffer.alloc(8);
  seqBuf.writeBigUInt64BE(BigInt(seq));
  h.update(seqBuf);
  h.update(Buffer.from(artifactHashHex, 'hex'));
  return h.digest('hex');
}

function innerHash(leftHex: string, rightHex: string): string {
  const h = createHash('sha256');
  h.update(Buffer.from([INNER]));
  h.update(Buffer.from(leftHex, 'hex'));
  h.update(Buffer.from(rightHex, 'hex'));
  return h.digest('hex');
}

/** Deterministic root over leaf hashes for seqs 1..size. Empty tree = H(0x00). */
export function merkleRoot(leafHashes: string[]): string {
  if (leafHashes.length === 0) return createHash('sha256').update(Buffer.from([LEAF])).digest('hex');
  let level = [...leafHashes];
  while (level.length > 1) {
    if (level.length % 2 === 1) level.push(level[level.length - 1]);
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(innerHash(level[i], level[i + 1]));
    level = next;
  }
  return level[0];
}

/** Inclusion proof for 1-based index within `size` leaves. */
export function merkleProof(leafHashes: string[], index: number): ProofNode[] {
  if (index < 1 || index > leafHashes.length) throw new RangeError('index outside tree');
  const proof: ProofNode[] = [];
  let level = [...leafHashes];
  let i = index - 1;
  while (level.length > 1) {
    if (level.length % 2 === 1) level.push(level[level.length - 1]);
    const sibling = i % 2 === 0 ? i + 1 : i - 1;
    proof.push({ hash: level[sibling], side: sibling < i ? 'left' : 'right' });
    const next: string[] = [];
    for (let j = 0; j < level.length; j += 2) next.push(innerHash(level[j], level[j + 1]));
    level = next;
    i = Math.floor(i / 2);
  }
  return proof;
}

/**
 * Independent verification path (clients / audits use this). The side
 * sequence must encode the index's bits and the proof depth must match
 * (index, size), so a proof cannot be re-pointed at another position.
 */
export function merkleVerify(
  leaf: string,
  proof: ProofNode[],
  index: number,
  size: number,
  root: string
): boolean {
  if (index < 1 || index > size) return false;
  let s = size;
  let depth = 0;
  while (s > 1) {
    s = Math.ceil(s / 2);
    depth++;
  }
  if (proof.length !== depth) return false;
  let current = leaf;
  let i = index - 1;
  for (let k = 0; k < depth; k++) {
    const node = proof[k];
    const bit = i & 1; // 0 → sibling on the right (also covers the duplicated last leaf)
    if ((node.side === 'right') !== (bit === 0)) return false;
    current = bit === 0 ? innerHash(current, node.hash) : innerHash(node.hash, current);
    i >>= 1;
  }
  return current === root;
}
