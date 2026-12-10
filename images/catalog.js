import { readdir } from 'node:fs/promises';
import { join } from 'node:path';
import {
  boundedRead, decode, digestId, EvidenceError, MIB, parseJson, requireEvidence, sha256,
} from '../common/contracts.js';
import { atomicWriteFile, fetchObject, storeObject } from '../vault/files.js';
import { inspectElf, parseElf } from './elf.js';
import {
  buildIndexFromElfBytes, buildSymbolIndex, decodeSymbolIndex, INDEX_LIMIT,
} from './index.js';

export const IMAGE_LIMIT = 32 * MIB;
export const MAX_CAPTURE_IMAGES = 64;
const MATERIALS_LIMIT = 8 * MIB;
// Compact indexes are roughly 20-40 bytes per symbol/region plus names;
// this budget keeps every image of the 36-image rotating workload resident
// while staying well inside the 128 MiB old-generation limit.
const MAX_QUERY_CACHE_BYTES = 96 * MIB;
const MAX_QUERY_CACHE_ENTRIES = 128;
const IMAGE_DIGEST_RE = /^[0-9a-f]{64}$/;

export function describeImage(digest, image) {
  return {
    digest,
    arch: image.arch,
    type: image.type,
    buildId: image.buildId,
    symbolCount: image.symbolCount,
    executableLoads: image.loads.map(segment => ({
      index: segment.index,
      offset: `0x${segment.offset.toString(16)}`,
      address: `0x${segment.address.toString(16)}`,
      length: `0x${segment.length.toString(16)}`,
    })),
  };
}

export class ImageCatalog {
  #directory;
  #indexDirectory;
  #materialsPath;
  #queryCache = new Map();
  #queryBytes = 0;
  #materials = null;

  constructor(root) {
    this.#directory = join(root, 'objects', 'images');
    this.#indexDirectory = join(root, 'objects', 'index');
    this.#materialsPath = join(root, 'symbol-materials.json');
  }

  get imageDirectory() {
    return this.#directory;
  }

  get indexDirectory() {
    return this.#indexDirectory;
  }

  get materialsPath() {
    return this.#materialsPath;
  }

  async register(path) {
    const bytes = await boundedRead(path, IMAGE_LIMIT, 'ELF image');
    const table = parseElf(bytes);
    const digest = await storeObject(this.#directory, bytes, IMAGE_LIMIT, 'registered ELF image');
    // Prepare the compact query material once at registration so later
    // archiving, replay and handover reads stay fast and memory-bounded.
    const index = buildSymbolIndex({
      digest,
      imageSize: bytes.length,
      arch: table.arch,
      type: table.type,
      buildId: table.buildId,
      loads: table.loads,
      regions: table.regions,
      symbolCount: table.symbols.length,
      origin: 'elf-bytes',
    });
    const container = index.toContainer();
    const indexDigest = await this.storeIndex(container);
    const registry = await this.readMaterialsRegistry();
    registry.materials[digest] = {
      index: indexDigest,
      tableSha256: index.tableSha256,
      imageSha256: digest,
      imageSize: bytes.length,
      arch: table.arch,
      buildId: table.buildId,
      symbolCount: table.symbols.length,
      regionCount: index.regionCount,
      nameCount: index.nameCount,
      bytes: container.length,
    };
    await this.writeMaterialsRegistry(registry);
    return describeImage(digest, {
      arch: table.arch,
      type: table.type,
      buildId: table.buildId,
      symbolCount: table.symbols.length,
      loads: table.loads,
    });
  }

  async read(digest) {
    digestId(digest, 'image digest');
    const bytes = await this.fetchImageBytes(digest);
    if (bytes === null) return null;
    return { image: inspectElf(bytes), size: bytes.length };
  }

  /** Content-addressed, SHA-256 verified original ELF bytes; null when absent. */
  async fetchImageBytes(digest) {
    digestId(digest, 'image digest');
    return fetchObject(this.#directory, digest, IMAGE_LIMIT, 'registered ELF image');
  }

  async listImageDigests() {
    let names;
    try {
      names = await readdir(this.#directory);
    } catch (error) {
      if (error.code === 'ENOENT') return [];
      throw error;
    }
    return names.filter(name => IMAGE_DIGEST_RE.test(name)).sort();
  }

  async storeIndex(bytes) {
    requireEvidence(bytes.length <= INDEX_LIMIT, 'INPUT_LIMIT', 'symbol index exceeds the material limit');
    return storeObject(this.#indexDirectory, bytes, INDEX_LIMIT, 'symbol query index');
  }

  async fetchIndex(digest) {
    digestId(digest, 'index digest');
    return fetchObject(this.#indexDirectory, digest, INDEX_LIMIT, 'symbol query index');
  }

  async readMaterialsRegistry() {
    if (this.#materials) return this.#materials;
    let bytes;
    try {
      bytes = await boundedRead(this.#materialsPath, MATERIALS_LIMIT, 'symbol materials registry');
    } catch (error) {
      if (error.code === 'ENOENT') {
        this.#materials = { schema: 1, format: 'airbench-symbol-materials', materials: {} };
        return this.#materials;
      }
      throw error;
    }
    const registry = parseJson(decode(bytes, 'symbol materials registry'), 'symbol materials registry');
    requireEvidence(registry?.schema === 1 && typeof registry.materials === 'object' && registry.materials !== null,
      'EVIDENCE_INTEGRITY', 'symbol materials registry has an unsupported shape');
    this.#materials = registry;
    return registry;
  }

  async writeMaterialsRegistry(registry) {
    const bytes = Buffer.from(JSON.stringify(registry, null, 2) + '\n', 'utf8');
    requireEvidence(bytes.length <= MATERIALS_LIMIT, 'INPUT_LIMIT', 'symbol materials registry exceeds the limit');
    await atomicWriteFile(this.#materialsPath, bytes);
    this.#materials = registry;
    return sha256(bytes);
  }

  /** Merge imported materials; conflicting bindings for one image are rejected. */
  async mergeMaterials(registry) {
    const current = await this.readMaterialsRegistry();
    const incoming = registry?.materials ?? {};
    for (const [image, entry] of Object.entries(incoming)) {
      digestId(image, 'material image digest');
      requireEvidence(entry && IMAGE_DIGEST_RE.test(entry.index ?? ''), 'EVIDENCE_INTEGRITY',
        `material for image ${image} lacks an index digest`);
      const existing = current.materials[image];
      if (existing && existing.index !== entry.index) {
        throw new EvidenceError('EVIDENCE_INTEGRITY',
          `symbol materials for image ${image} conflict with the case receipt`);
      }
      current.materials[image] = { ...existing, ...entry };
    }
    await this.writeMaterialsRegistry(current);
    return current;
  }

  #remember(digest, index) {
    const existing = this.#queryCache.get(digest);
    if (existing) this.#queryBytes -= existing.byteSize;
    this.#queryCache.set(digest, index);
    this.#queryBytes += index.byteSize;
    this.#queryCache.delete(digest);
    this.#queryCache.set(digest, index);
    while (this.#queryCache.size > MAX_QUERY_CACHE_ENTRIES ||
      (this.#queryCache.size > 1 && this.#queryBytes > MAX_QUERY_CACHE_BYTES)) {
      const oldest = this.#queryCache.keys().next().value;
      const entry = this.#queryCache.get(oldest);
      this.#queryBytes -= entry.byteSize;
      this.#queryCache.delete(oldest);
    }
  }

  /**
   * Resolve a digest to a compact query index.  A case-attached prepared
   * material is used when its container is intact and bound to the digest;
   * any problem falls back to a fresh deterministic parse of the original
   * ELF bytes (which the caller already verified by content digest).
   */
  async queryIndex(digest, bytes, { useMaterials = true } = {}) {
    const cached = this.#queryCache.get(digest);
    if (cached) {
      this.#queryCache.delete(digest);
      this.#queryCache.set(digest, cached);
      return cached;
    }
    if (useMaterials) {
      try {
        const registry = await this.readMaterialsRegistry();
        const entry = registry.materials[digest];
        if (entry?.index) {
          const container = await this.fetchIndex(entry.index);
          if (container) {
            const index = decodeSymbolIndex(container, { expectedImage: digest, materialDigest: entry.index });
            this.#remember(digest, index);
            return index;
          }
        }
      } catch (error) {
        if (!(error instanceof EvidenceError)) throw error;
        // A bad optional material must never block attribution from originals.
      }
    }
    const index = buildIndexFromElfBytes(bytes, digest, { origin: 'elf-bytes' });
    this.#remember(digest, index);
    return index;
  }

  /** Forget cached indexes (used by tests that mutate objects on disk). */
  resetQueryCache() {
    this.#queryCache.clear();
    this.#queryBytes = 0;
  }

  view(pins = null, options = {}) {
    return new CaptureImages(this, pins, options);
  }
}

class CaptureImages {
  #catalog;
  #pins;
  #useMaterials;
  #seen = new Map();
  #resolved = new Map();
  #origins = new Map();

  constructor(catalog, pins, { useMaterials = true } = {}) {
    this.#catalog = catalog;
    this.#pins = pins === null ? null : new Map(pins.map(pin => [pin.digest, pin]));
    this.#useMaterials = useMaterials;
  }

  /** digest -> 'prepared-index' | 'elf-bytes' | 'pinned-unavailable' | 'missing' */
  origins() {
    return Object.fromEntries(this.#origins);
  }

  async lookup(digest) {
    const memo = this.#resolved.get(digest);
    if (memo !== undefined) return memo;
    const seen = this.#seen.get(digest);
    if (seen?.available === false) {
      this.#resolved.set(digest, null);
      return null;
    }
    if (!seen) {
      requireEvidence(this.#seen.size < MAX_CAPTURE_IMAGES, 'INPUT_LIMIT',
        'capture references too many sampled ELF images');
    }
    const pin = this.#pins?.get(digest) ?? null;
    requireEvidence(this.#pins === null || pin, 'EVIDENCE_INTEGRITY',
      `replay is missing an availability decision for image ${digest}`);
    if (pin?.available === false) {
      const actual = { digest, available: false, buildId: null };
      requireEvidence(pin.available === actual.available && pin.buildId === actual.buildId,
        'EVIDENCE_INTEGRITY', `pinned image ${digest} identity changed`);
      this.#seen.set(digest, actual);
      this.#origins.set(digest, 'pinned-unavailable');
      this.#resolved.set(digest, null);
      return null;
    }
    const bytes = await this.#catalog.fetchImageBytes(digest);
    if (pin?.available) {
      requireEvidence(bytes, 'EVIDENCE_INTEGRITY', `pinned image ${digest} is unavailable`);
    }
    if (!bytes) {
      this.#seen.set(digest, { digest, available: false, buildId: null });
      this.#origins.set(digest, 'missing');
      this.#resolved.set(digest, null);
      return null;
    }
    const image = await this.#catalog.queryIndex(digest, bytes, { useMaterials: this.#useMaterials });
    if (pin) {
      requireEvidence(pin.available === true && pin.buildId === image.buildId,
        'EVIDENCE_INTEGRITY', `pinned image ${digest} identity changed`);
    }
    this.#seen.set(digest, { digest, available: true, buildId: image.buildId });
    this.#origins.set(digest, image.origin === 'prepared-index' ? 'prepared-index' : 'elf-bytes');
    this.#resolved.set(digest, image);
    return image;
  }

  evidence() {
    requireEvidence(this.#pins === null || this.#pins.size === this.#seen.size, 'EVIDENCE_INTEGRITY',
      'replay availability index contains unused pinned images');
    return [...this.#seen.values()].sort((a, b) => a.digest.localeCompare(b.digest, 'en'));
  }
}
