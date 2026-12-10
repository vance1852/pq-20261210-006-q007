import { sha256 } from '../common/contracts.js';
import { readCapture } from '../capture/protocol.js';
import {
  buildIndexFromElfBytes, decodeSymbolIndex, verifyIndexAgainstElf,
} from '../images/index.js';

/** Image digests referenced by every mapping record of a sealed capture. */
export async function captureImageDigests(captureBytes) {
  const { events } = readCapture(captureBytes);
  const digests = new Set();
  for (const event of events) {
    if (event.kind === 'snapshot') {
      for (const mapping of event.mappings) digests.add(mapping.image);
    } else if (event.kind === 'map') {
      digests.add(event.mapping.image);
    }
  }
  return [...digests].sort();
}

/**
 * Build compact symbol query materials for registered ELFs and persist them
 * as content-addressed index objects plus the vault registry.  Without a
 * case scope every registered image is prepared; with a case/revision only
 * the images referenced by that revision's original capture are prepared.
 */
export async function prepareVaultMaterials(vault, { caseId = null, revision = null } = {}) {
  const catalog = vault.symbolCatalog;
  let digests;
  let scope = 'all-registered-images';
  if (caseId) {
    const { receipt } = await vault.read(caseId, revision);
    const captureBytes = await vault.readObject('capture', receipt.capture);
    digests = await captureImageDigests(captureBytes);
    scope = `case:${caseId}@${receipt.revision}`;
  } else {
    digests = await catalog.listImageDigests();
  }
  const registry = await catalog.readMaterialsRegistry();
  const prepared = [];
  const reused = [];
  for (const digest of digests) {
    const bytes = await catalog.fetchImageBytes(digest);
    if (bytes === null) {
      prepared.push({ image: digest, state: 'missing-original-elf' });
      continue;
    }
    const index = buildIndexFromElfBytes(bytes, digest, { origin: 'elf-bytes' });
    const container = index.toContainer();
    const indexDigest = sha256(container);
    await catalog.storeIndex(container);
    const entry = {
      index: indexDigest,
      tableSha256: index.tableSha256,
      imageSha256: digest,
      imageSize: bytes.length,
      arch: index.arch,
      buildId: index.buildId,
      symbolCount: index.symbolCount,
      regionCount: index.regionCount,
      nameCount: index.nameCount,
      bytes: container.length,
    };
    const previous = registry.materials[digest];
    registry.materials[digest] = entry;
    if (previous?.index === indexDigest) reused.push(digest);
    else prepared.push({ image: digest, state: 'prepared', ...entry });
  }
  await catalog.writeMaterialsRegistry(registry);
  return { schema: 1, scope, images: digests.length, prepared, reused: reused.length, registryPath: catalog.materialsPath };
}

/**
 * Check every attached material against the case's original ELF bytes and
 * the registry binding.  This is the receiver-side applicability check that
 * distinguishes confirmed materials from another build or incomplete pack.
 */
export async function verifyVaultMaterials(vault, { caseId = null, revision = null } = {}) {
  const catalog = vault.symbolCatalog;
  const registry = await catalog.readMaterialsRegistry();
  const checks = [];
  const seen = new Set();
  let scopeDigests = null;
  if (caseId) {
    const { receipt } = await vault.read(caseId, revision);
    const captureBytes = await vault.readObject('capture', receipt.capture);
    scopeDigests = await captureImageDigests(captureBytes);
  }
  const digests = scopeDigests ?? Object.keys(registry.materials).sort();
  for (const digest of digests) {
    seen.add(digest);
    const entry = registry.materials[digest];
    const imageBytes = await catalog.fetchImageBytes(digest);
    if (!entry) {
      checks.push({ image: digest, state: 'not-prepared', present: imageBytes !== null });
      continue;
    }
    if (imageBytes === null) {
      checks.push({ image: digest, index: entry.index, state: 'missing-original-elf' });
      continue;
    }
    let index;
    try {
      const container = await catalog.fetchIndex(entry.index);
      if (container === null) {
        checks.push({ image: digest, index: entry.index, state: 'missing-index' });
        continue;
      }
      index = decodeSymbolIndex(container);
    } catch (error) {
      checks.push({
        image: digest, index: entry.index, state: 'malformed-index',
        detail: error.message ?? String(error),
      });
      continue;
    }
    if (index.digest !== digest) {
      checks.push({
        image: digest, index: entry.index, state: 'wrong-build',
        detail: `material is bound to image ${index.digest} instead of ${digest}`,
        buildId: index.buildId,
      });
      continue;
    }
    const result = verifyIndexAgainstElf(index, imageBytes, digest);
    checks.push({
      image: digest,
      index: entry.index,
      state: result.state,
      detail: result.detail ?? null,
      buildId: result.buildId ?? index.buildId,
      symbolCount: result.symbolCount ?? index.symbolCount,
      regionCount: result.regionCount ?? index.regionCount,
      tableSha256: result.tableSha256 ?? index.tableSha256,
    });
  }
  // Registry entries for images outside the requested scope are still reported.
  if (scopeDigests) {
    for (const digest of Object.keys(registry.materials).sort()) {
      if (seen.has(digest)) continue;
      const entry = registry.materials[digest];
      const imageBytes = await catalog.fetchImageBytes(digest);
      const result = imageBytes
        ? verifyIndexAgainstElf(decodeSafe(await catalog.fetchIndex(entry.index)), imageBytes, digest)
        : { state: 'missing-original-elf' };
      checks.push({ image: digest, index: entry.index, state: result.state, scope: 'registry-only' });
    }
  }
  const counts = {};
  for (const check of checks) counts[check.state] = (counts[check.state] ?? 0) + 1;
  return { schema: 1, counts, materials: checks.sort((a, b) => a.image < b.image ? -1 : a.image > b.image ? 1 : 0) };
}

function decodeSafe(container) {
  if (!container) throw new Error('index object missing');
  return decodeSymbolIndex(container);
}
