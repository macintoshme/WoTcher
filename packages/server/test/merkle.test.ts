import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { leafHash, merkleProof, merkleRoot, merkleVerify } from '../src/merkle.js';

const leafFor = (seq: number, text: string) =>
  leafHash(seq, createHash('sha256').update(text).digest('hex'));

describe('Merkle tree (RFC 6962 shapes, 05)', () => {
  for (const size of [0, 1, 2, 3, 5, 8, 9, 16]) {
    it(`roots + proofs at size ${size}`, () => {
      const leaves = Array.from({ length: size }, (_, i) => leafFor(i + 1, `artifact ${i + 1}`));
      const root = merkleRoot(leaves);
      if (size === 0) {
        expect(root).toBe(createHash('sha256').update(Buffer.from([0x00])).digest('hex'));
        return;
      }
      for (let index = 1; index <= size; index++) {
        const proof = merkleProof(leaves, index);
        expect(merkleVerify(leaves[index - 1], proof, index, size, root)).toBe(true);
        if (size > 1) {
          // re-pointed proofs must fail: same proof, wrong index
          const wrong = (index % size) + 1;
          expect(merkleVerify(leaves[index - 1], proof, wrong, size, root)).toBe(false);
        }
      }
    });
  }

  it('editing a leaf changes the root; moving an artifact between seqs changes its leaf', () => {
    const leaves = [leafFor(1, 'a'), leafFor(2, 'b'), leafFor(3, 'c')];
    const root = merkleRoot(leaves);
    expect(merkleRoot([leafFor(1, 'a'), leafFor(2, 'B'), leafFor(3, 'c')])).not.toBe(root);
    expect(leafFor(1, 'a')).not.toBe(leafFor(2, 'a')); // seq is committed into the leaf
  });

  it('appending never reorders history (roots of prefixes are distinct and proofs stable)', () => {
    const leaves = [leafFor(1, 'a'), leafFor(2, 'b')];
    const root2 = merkleRoot(leaves);
    const proof1 = merkleProof(leaves, 1);
    leaves.push(leafFor(3, 'c'));
    // proof captured at size 2 must NOT verify against the size-3 tree
    expect(merkleVerify(leaves[0], proof1, 1, 3, merkleRoot(leaves))).toBe(false);
    // the size-2 proof verifies against size 2 — checkpoints pin which tree
    expect(merkleVerify(leaves[0], proof1, 1, 2, root2)).toBe(true);
  });
});
