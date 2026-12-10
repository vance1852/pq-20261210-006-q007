import assert from 'node:assert/strict';
import test from 'node:test';
import { sha256 } from '../common/contracts.js';
import { inspectElf } from '../images/elf.js';
import {
  buildIndexFromElfBytes, buildSymbolIndex, decodeSymbolIndex,
  verifyIndexAgainstElf,
} from '../images/index.js';
import { elfBytes } from '../samples/synthetic-elf.js';
import { buildLargeElf } from '../samples/large-workload.js';

function compareLookup(reference, index, addresses) {
  for (const address of addresses) {
    const expected = reference.symbolAt(address);
    const actual = index.symbolAt(address);
    if (expected.reason) {
      assert.deepEqual(actual, { reason: expected.reason }, `address ${address.toString(16)}`);
    } else {
      assert.equal(actual.reason, undefined, `address ${address.toString(16)}`);
      assert.equal(actual.name, expected.name);
      assert.equal(actual.start, expected.start);
      assert.equal(actual.end, expected.end);
      assert.equal(actual.offset, expected.offset);
    }
  }
}

test('compact index reproduces inspectElf resolution for aliases, overlaps and boundaries', () => {
  const bytes = elfBytes({ customSymbols: [
    { name: 'weak_alias', offset: 16, size: 16, bind: 2 },
    { name: 'stable_alias', offset: 16, size: 16 },
    { name: 'fuse', offset: 16, size: 16 },
    { name: 'outer', offset: 32, size: 24 },
    { name: 'inner', offset: 40, size: 8 },
    { name: 'next', offset: 56, size: 4 },
    { name: 'zero_size', offset: 64, size: 0 },
    { name: 'data', offset: 64, size: 16, type: 1 },
  ] });
  const digest = sha256(bytes);
  const reference = inspectElf(bytes);
  const index = buildIndexFromElfBytes(bytes, digest);
  assert.equal(index.digest, digest);
  assert.equal(index.buildId, 'ab'.repeat(16));
  const addresses = [];
  for (let address = 0x4000n; address <= 0x4090n; address += 1n) addresses.push(address);
  for (const point of [0x4010n, 0x4020n, 0x4030n, 0x4038n, 0x4040n, 0x4048n, 0x4050n, 0x4058n, 0x405cn, 0x4060n]) {
    addresses.push(point, point - 1n);
  }
  compareLookup(reference, index, addresses);
  // Canonical alias selection is preserved even though the compact table keeps one name.
  assert.equal(index.symbolAt(0x4010n).name, 'fuse');
  assert.equal(index.symbolAt(0x401fn).name, 'fuse');
  assert.equal(index.symbolAt(0x4020n).name, 'outer');
  assert.equal(index.symbolAt(0x4028n).reason, 'ambiguous-symbol');
  assert.equal(index.symbolAt(0x402fn).reason, 'ambiguous-symbol');
  assert.equal(index.symbolAt(0x4030n).name, 'outer');
  assert.equal(index.symbolAt(0x4038n).name, 'next');
  assert.deepEqual(index.symbolAt(0x403cn), { reason: 'no-symbol' });
});

test('compact index answers every function of a 16k-class generated image identically', () => {
  const bytes = buildLargeElf({ imageIndex: 7, symbols: 4000 });
  const digest = sha256(bytes);
  const reference = inspectElf(bytes);
  const index = buildIndexFromElfBytes(bytes, digest);
  assert.equal(index.symbolCount, 4000);
  assert.equal(index.regionCount, 4000);
  for (let j = 0; j < 4000; j += 37) {
    const start = 0x1000n + BigInt(j * 32);
    const hit = index.symbolAt(start);
    assert.equal(hit.name, `p7_fn${j}`);
    assert.equal(hit.start, `0x${start.toString(16)}`);
    assert.equal(hit.offset, '0x0');
    assert.equal(index.symbolAt(start + 31n).name, `p7_fn${j}`);
    compareLookup(reference, index, [start, start + 1n, start + 31n]);
  }
  // One past the contiguous text end is uncovered; the first byte before it too.
  assert.deepEqual(index.symbolAt(0x1000n + BigInt(4000 * 32)), { reason: 'no-symbol' });
  assert.deepEqual(index.symbolAt(0xfffn), { reason: 'no-symbol' });
});

test('index container round-trips and detects tampering and foreign builds', () => {
  const bytesA = elfBytes();
  const bytesB = elfBytes({ identity: 0xde, customSymbols: [
    { name: 'replacement', offset: 16, size: 16 },
  ] });
  const digestA = sha256(bytesA);
  const digestB = sha256(bytesB);
  const indexA = buildIndexFromElfBytes(bytesA, digestA);
  const container = indexA.toContainer();
  const decoded = decodeSymbolIndex(container, { expectedImage: digestA });
  assert.equal(decoded.symbolAt(0x4010n).name, 'rig_fuse');
  assert.equal(decoded.tableSha256, indexA.tableSha256);

  assert.throws(() => decodeSymbolIndex(container, { expectedImage: digestB }),
    /another build/);
  const tampered = Buffer.from(container);
  tampered[tampered.length - 1] ^= 0xff;
  assert.throws(() => decodeSymbolIndex(tampered), /fingerprint mismatch|tables are incomplete/);
  assert.throws(() => decodeSymbolIndex(Buffer.alloc(16)), /bad magic|truncated/);

  const verified = verifyIndexAgainstElf(decoded, bytesA, digestA);
  assert.equal(verified.ok, true);
  assert.equal(verified.state, 'verified');
  const foreign = verifyIndexAgainstElf(decoded, bytesB, digestA);
  assert.equal(foreign.ok, false);
  assert.equal(foreign.state, 'incomplete');
  const wrongBuild = verifyIndexAgainstElf(decoded, bytesB, digestB);
  assert.equal(wrongBuild.state, 'wrong-build');
});

test('buildSymbolIndex accepts a parsed table and serializes deterministic bytes', () => {
  const bytes = elfBytes();
  const first = buildIndexFromElfBytes(bytes, sha256(bytes));
  const second = buildIndexFromElfBytes(bytes, sha256(bytes));
  assert.equal(sha256(first.toContainer()), sha256(second.toContainer()));
  const viaTable = buildSymbolIndex({
    digest: sha256(bytes), imageSize: bytes.length,
    arch: first.arch, type: first.type, buildId: first.buildId, loads: first.loads,
    regions: [], symbolCount: 0,
  });
  assert.equal(viaTable.regionCount, 0);
  assert.deepEqual(viaTable.symbolAt(0x1000n), { reason: 'no-symbol' });
});
