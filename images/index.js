import { createHash } from 'node:crypto';
import { EvidenceError, hex, requireEvidence } from '../common/contracts.js';
import { parseElf } from './elf.js';

// Compact, content-bound symbol query material.
//
// The index is the precomputed answer table for address -> function identity.
// It is derived deterministically from one registered ELF byte string and is
// bound to that ELF's SHA-256.  The runtime lookup is a binary search over
// flat typed arrays; unlike inspectElf() it keeps no symbol/alias object
// graphs, so dozens of 16k-function images fit the workstation memory budget.
//
// Container layout:
//   magic      8 bytes  "AIRBIDX1"
//   headerLen u32LE
//   header     UTF-8 JSON (fields listed in HEADER_KEYS)
//   body       deterministic binary tables (see packBody)
//
// The header carries tableSha256 over the body; the whole container is
// content-addressed by the vault object store.

export const INDEX_MAGIC = Buffer.from('AIRBIDX1', 'ascii');
export const INDEX_SCHEMA = 1;
export const INDEX_FORMAT = 'airbench-symbol-index';
export const INDEX_LIMIT = 64 * 1024 * 1024;
const NAME_DECODER = new TextDecoder('utf-8', { fatal: true });

function sha256Buffer(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function packBody(regions) {
  const nameIds = new Map();
  const names = [];
  const rows = regions.map(region => {
    if (region.symbol === null) {
      return { rStart: region.start, rEnd: region.end, sStart: 0n, sEnd: 0n, nameId: -1 };
    }
    const symbol = region.symbol;
    let id = nameIds.get(symbol.name);
    if (id === undefined) {
      id = names.length;
      nameIds.set(symbol.name, id);
      names.push(symbol.name);
    }
    return {
      rStart: region.start,
      rEnd: region.end,
      sStart: symbol.start,
      sEnd: symbol.end,
      nameId: id,
    };
  });
  const nameBytes = Buffer.concat(names.map(name => Buffer.from(name, 'utf8')));
  const nameOffsets = Buffer.alloc((names.length + 1) * 4);
  let cursor = 0;
  names.forEach((name, index) => {
    nameOffsets.writeUInt32LE(cursor, index * 4);
    cursor += Buffer.byteLength(name, 'utf8');
  });
  nameOffsets.writeUInt32LE(cursor, names.length * 4);

  const R = rows.length;
  const body = Buffer.alloc(16 + R * 36 + (names.length + 1) * 4 + nameBytes.length);
  body.writeUInt32LE(R, 0);
  body.writeUInt32LE(names.length, 4);
  body.writeUInt32LE(nameBytes.length, 8);
  body.writeUInt32LE(0, 12);
  const starts = new BigUint64Array(body.buffer, body.byteOffset + 16, R);
  const ends = new BigUint64Array(body.buffer, body.byteOffset + 16 + 8 * R, R);
  const symStarts = new BigUint64Array(body.buffer, body.byteOffset + 16 + 16 * R, R);
  const symEnds = new BigUint64Array(body.buffer, body.byteOffset + 16 + 24 * R, R);
  const nameIdsView = new Int32Array(body.buffer, body.byteOffset + 16 + 32 * R, R);
  rows.forEach((row, index) => {
    starts[index] = row.rStart;
    ends[index] = row.rEnd;
    symStarts[index] = row.sStart;
    symEnds[index] = row.sEnd;
    nameIdsView[index] = row.nameId;
  });
  const offsetsAt = 16 + 36 * R;
  nameOffsets.copy(body, offsetsAt);
  nameBytes.copy(body, offsetsAt + nameOffsets.length);
  return { body, nameBytes, nameOffsets, regionCount: R, nameCount: names.length };
}

export class SymbolQueryIndex {
  #regionStart;
  #regionEnd;
  #symbolStart;
  #symbolEnd;
  #nameId;
  #nameTable;
  #nameOffsets;
  #nameCache = new Map();
  #body;

  constructor(meta, packed) {
    this.digest = meta.image;
    this.imageSize = meta.imageSize;
    this.arch = meta.arch;
    this.type = meta.type;
    this.buildId = meta.buildId;
    this.loads = meta.loads;
    this.symbolCount = meta.symbolCount;
    this.regionCount = packed.regionCount;
    this.nameCount = packed.nameCount;
    this.tableSha256 = meta.tableSha256;
    this.origin = meta.origin ?? 'elf-bytes';
    this.materialDigest = meta.materialDigest ?? null;
    this.byteSize = packed.body.length;
    this.#body = packed.body;
    const R = packed.regionCount;
    this.#regionStart = new BigUint64Array(packed.body.buffer, packed.body.byteOffset + 16, R);
    this.#regionEnd = new BigUint64Array(packed.body.buffer, packed.body.byteOffset + 16 + 8 * R, R);
    this.#symbolStart = new BigUint64Array(packed.body.buffer, packed.body.byteOffset + 16 + 16 * R, R);
    this.#symbolEnd = new BigUint64Array(packed.body.buffer, packed.body.byteOffset + 16 + 24 * R, R);
    this.#nameId = new Int32Array(packed.body.buffer, packed.body.byteOffset + 16 + 32 * R, R);
    this.#nameOffsets = new Uint32Array(packed.body.buffer,
      packed.body.byteOffset + 16 + 36 * R, packed.nameCount + 1);
    this.#nameTable = packed.body.subarray(
      16 + 36 * R + 4 * (packed.nameCount + 1),
      packed.body.length);
  }

  /** Exact semantic equivalent of inspectElf(...).symbolAt(virtualAddress). */
  symbolAt(virtualAddress) {
    const starts = this.#regionStart;
    let low = 0;
    let high = this.regionCount;
    while (low < high) {
      const middle = (low + high) >>> 1;
      if (starts[middle] <= virtualAddress) low = middle + 1;
      else high = middle;
    }
    const index = low - 1;
    if (index < 0 || virtualAddress >= this.#regionEnd[index]) return { reason: 'no-symbol' };
    const nameId = this.#nameId[index];
    if (nameId < 0) return { reason: 'ambiguous-symbol' };
    const symbolStart = this.#symbolStart[index];
    return {
      name: this.#name(nameId),
      start: hex(symbolStart),
      end: hex(this.#symbolEnd[index]),
      offset: hex(virtualAddress - symbolStart),
    };
  }

  #name(id) {
    const cached = this.#nameCache.get(id);
    if (cached !== undefined) return cached;
    const begin = this.#nameOffsets[id];
    const end = this.#nameOffsets[id + 1];
    const name = NAME_DECODER.decode(this.#nameTable.subarray(begin, end));
    this.#nameCache.set(id, name);
    return name;
  }

  header() {
    return {
      schema: INDEX_SCHEMA,
      format: INDEX_FORMAT,
      image: this.digest,
      imageSize: this.imageSize,
      arch: this.arch,
      type: this.type,
      buildId: this.buildId,
      symbolCount: this.symbolCount,
      regionCount: this.regionCount,
      nameCount: this.nameCount,
      tableSha256: this.tableSha256,
      loads: this.loads.map(segment => ({
        index: segment.index,
        offset: hex(segment.offset),
        address: hex(segment.address),
        length: hex(segment.length),
      })),
    };
  }

  toContainer() {
    const headerBytes = Buffer.from(JSON.stringify(this.header()), 'utf8');
    const container = Buffer.alloc(INDEX_MAGIC.length + 4 + headerBytes.length + this.#body.length);
    INDEX_MAGIC.copy(container, 0);
    container.writeUInt32LE(headerBytes.length, INDEX_MAGIC.length);
    headerBytes.copy(container, INDEX_MAGIC.length + 4);
    this.#body.copy(container, INDEX_MAGIC.length + 4 + headerBytes.length);
    return container;
  }
}

/** Build a compact index from a parsed ELF table (see parseElf). */
export function buildSymbolIndex({
  digest, imageSize, arch, type, buildId, loads, regions, symbolCount, origin = 'elf-bytes',
}) {
  const packed = packBody(regions);
  const tableSha256 = sha256Buffer(packed.body);
  return new SymbolQueryIndex({
    image: digest, imageSize, arch, type, buildId, loads, symbolCount,
    tableSha256, origin,
  }, packed);
}

/** Parse original ELF bytes and build the compact index in one step. */
export function buildIndexFromElfBytes(bytes, digest, { origin = 'elf-bytes' } = {}) {
  const table = parseElf(bytes);
  return buildSymbolIndex({
    digest,
    imageSize: bytes.length,
    arch: table.arch,
    type: table.type,
    buildId: table.buildId,
    loads: table.loads,
    regions: table.regions,
    symbolCount: table.symbols.length,
    origin,
  });
}

/** Decode a container previously produced by toContainer(). */
export function decodeSymbolIndex(container, { expectedImage = null, materialDigest = null } = {}) {
  requireEvidence(Buffer.isBuffer(container) && container.length >= INDEX_MAGIC.length + 4,
    'EVIDENCE_INTEGRITY', 'symbol index is truncated');
  requireEvidence(container.subarray(0, INDEX_MAGIC.length).equals(INDEX_MAGIC),
    'EVIDENCE_INTEGRITY', 'symbol index has a bad magic marker');
  const headerLength = container.readUInt32LE(INDEX_MAGIC.length);
  const headerStart = INDEX_MAGIC.length + 4;
  requireEvidence(headerLength > 0 && headerStart + headerLength < container.length,
    'EVIDENCE_INTEGRITY', 'symbol index header is out of range');
  let header;
  try {
    header = JSON.parse(container.subarray(headerStart, headerStart + headerLength).toString('utf8'));
  } catch (error) {
    throw new EvidenceError('EVIDENCE_INTEGRITY', 'symbol index header is not valid JSON', { cause: error });
  }
  requireEvidence(header?.schema === INDEX_SCHEMA && header.format === INDEX_FORMAT,
    'EVIDENCE_INTEGRITY', 'unsupported symbol index format');
  if (expectedImage !== null) {
    requireEvidence(header.image === expectedImage, 'EVIDENCE_INTEGRITY',
      `symbol index belongs to another build (${header.image} != ${expectedImage})`);
  }
  const bodyStart = headerStart + headerLength;
  const body = Buffer.from(container.subarray(bodyStart));
  requireEvidence(body.length >= 16, 'EVIDENCE_INTEGRITY', 'symbol index body is truncated');
  const regionCount = body.readUInt32LE(0);
  const nameCount = body.readUInt32LE(4);
  const nameBytes = body.readUInt32LE(8);
  const expectedLength = 16 + regionCount * 36 + (nameCount + 1) * 4 + nameBytes;
  requireEvidence(body.length === expectedLength, 'EVIDENCE_INTEGRITY',
    'symbol index tables are incomplete or have unexpected length');
  requireEvidence(sha256Buffer(body) === header.tableSha256, 'EVIDENCE_INTEGRITY',
    'symbol index table fingerprint mismatch');
  const loads = (header.loads ?? []).map(segment => ({
    index: segment.index,
    offset: BigInt(segment.offset),
    address: BigInt(segment.address),
    length: BigInt(segment.length),
  }));
  const packed = { body, regionCount, nameCount };
  const index = new SymbolQueryIndex({
    image: header.image,
    imageSize: header.imageSize ?? null,
    arch: header.arch,
    type: header.type,
    buildId: header.buildId ?? null,
    loads,
    symbolCount: header.symbolCount ?? regionCount,
    tableSha256: header.tableSha256,
    origin: 'prepared-index',
    materialDigest,
  }, packed);
  return index;
}

/**
 * Re-derive the expected index fingerprint from the original ELF bytes and
 * compare it with an attached material.  This is the receiver-side check that
 * a pack is the correct, complete material for the case's original ELF.
 */
export function verifyIndexAgainstElf(index, bytes, digest) {
  try {
    const fresh = buildIndexFromElfBytes(bytes, digest);
    if (index.digest !== digest) return { ok: false, state: 'wrong-build', detail: 'index image digest differs from the original ELF' };
    if (fresh.tableSha256 !== index.tableSha256) {
      return { ok: false, state: 'incomplete', detail: 'index tables do not match a complete parse of the original ELF' };
    }
    return {
      ok: true,
      state: 'verified',
      tableSha256: index.tableSha256,
      symbolCount: fresh.symbolCount,
      regionCount: fresh.regionCount,
      buildId: fresh.buildId,
    };
  } catch (error) {
    return { ok: false, state: 'incomplete', detail: `original ELF could not be re-parsed: ${error.message}` };
  }
}
