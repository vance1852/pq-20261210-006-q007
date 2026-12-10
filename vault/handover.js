import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import {
  EvidenceError, requireEvidence, sha256,
} from '../common/contracts.js';
import { ImageCatalog } from '../images/catalog.js';
import { frameLedger } from '../resolve/ledger.js';
import { publishFile, readMaybe } from './files.js';
import { captureImageDigests, verifyVaultMaterials } from './materials.js';

export const HANDOVER_MANIFEST = 'HANDOVER.json';
const MANIFEST_LIMIT = 32 * 1024 * 1024;
const BUNDLE_OBJECT_TYPES = new Set(['capture', 'policy', 'result', 'images', 'index']);
const SAFE_PATH = /^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/;

function receiptFileName(revision) {
  return `${String(revision).padStart(4, '0')}.json`;
}

function safeRelativePath(path) {
  requireEvidence(typeof path === 'string' && SAFE_PATH.test(path) && !path.includes('..'),
    'EVIDENCE_INTEGRITY', `handover bundle contains an unsafe path ${JSON.stringify(path)}`);
  return path;
}

async function readManifest(bundleDirectory) {
  const bytes = await readMaybe(join(bundleDirectory, HANDOVER_MANIFEST), MANIFEST_LIMIT, 'handover manifest');
  requireEvidence(bytes !== null, 'EVIDENCE_INTEGRITY', `handover bundle is missing ${HANDOVER_MANIFEST}`);
  const manifest = JSON.parse(bytes.toString('utf8'));
  requireEvidence(manifest?.schema === 1 && manifest.kind === 'airbench-handover-bundle' &&
    typeof manifest.caseId === 'string' && Array.isArray(manifest.files),
  'EVIDENCE_INTEGRITY', 'handover manifest has an unsupported shape');
  return manifest;
}

/**
 * Export the complete case chain (all revisions), every referenced object
 * (captures, policies, results, original ELFs) and the prepared symbol
 * materials into a self-contained directory that can be carried to another
 * workstation.  Missing original ELFs are recorded as missingImages rather
 * than fabricated.
 */
export async function packHandover(vault, caseId, destination, { revision = null } = {}) {
  const receipts = await vault.history(caseId);
  requireEvidence(receipts.length > 0, 'CASE_NOT_FOUND', `case ${caseId} has no revisions to hand over`);
  const focus = revision === null ? receipts.at(-1) : receipts[revision - 1];
  requireEvidence(focus, 'CASE_NOT_FOUND', `case ${caseId} has no revision ${revision}`);
  const bundle = resolve(destination);
  await mkdir(bundle, { recursive: true });

  const files = [];
  const seenPaths = new Set();
  const addFile = async (relativePath, bytes, role) => {
    const path = safeRelativePath(relativePath);
    // Content-addressed objects (and identical receipts across a chain walk)
    // are shared by revisions; include each bundle path exactly once.
    if (seenPaths.has(path)) return;
    seenPaths.add(path);
    await mkdir(join(bundle, join(path, '..')), { recursive: true });
    await writeFile(join(bundle, path), bytes, { mode: 0o600 });
    files.push({ path, role, sha256: sha256(bytes), bytes: bytes.length });
  };

  const imageDigests = new Set();
  const materialEntries = {};
  for (const record of receipts) {
    const receiptPath = join(vault.caseDirectory(caseId), receiptFileName(record.revision));
    const receiptBytes = await readFile(receiptPath);
    requireEvidence(sha256(receiptBytes) === record.digest, 'EVIDENCE_INTEGRITY',
      `receipt ${caseId}/${record.revision} failed its fingerprint while packing`);
    await addFile(join('cases', caseId, receiptFileName(record.revision)), receiptBytes, 'receipt');

    for (const type of ['capture', 'policy', 'result']) {
      const digest = record[type];
      const bytes = await vault.readObject(type, digest);
      await addFile(join('objects', type, digest), bytes, type);
      if (type === 'capture') {
        for (const image of await captureImageDigests(bytes)) imageDigests.add(image);
      }
    }
  }

  const missingImages = [];
  for (const digest of [...imageDigests].sort()) {
    const bytes = await vault.readObjectMaybe('images', digest);
    if (bytes === null) {
      missingImages.push(digest);
      continue;
    }
    await addFile(join('objects', 'images', digest), bytes, 'image');
  }

  const registry = await vault.symbolCatalog.readMaterialsRegistry();
  for (const digest of imageDigests) {
    const entry = registry.materials[digest];
    if (!entry?.index) continue;
    const indexBytes = await vault.readObjectMaybe('index', entry.index);
    if (indexBytes === null) {
      missingImages.push(`${digest}#index`);
      continue;
    }
    await addFile(join('objects', 'index', entry.index), indexBytes, 'index');
    materialEntries[digest] = entry;
  }
  if (Object.keys(materialEntries).length) {
    const bundleRegistry = { schema: 1, format: 'airbench-symbol-materials', materials: materialEntries };
    await addFile('symbol-materials.json', Buffer.from(JSON.stringify(bundleRegistry, null, 2) + '\n', 'utf8'),
      'materials-registry');
  }

  const manifest = {
    schema: 1,
    kind: 'airbench-handover-bundle',
    formatVersion: 1,
    caseId,
    focusRevision: focus.revision,
    run: focus.run,
    release: focus.release,
    createdAt: new Date().toISOString(),
    receipts: receipts.map(record => ({
      revision: record.revision,
      digest: record.digest,
      parent: record.parent,
      capture: record.capture,
      policy: record.policy,
      result: record.result,
    })),
    missingImages: missingImages.sort(),
    files: files.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0),
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  await writeFile(join(bundle, HANDOVER_MANIFEST), manifestBytes, { mode: 0o600 });
  return {
    bundle,
    caseId,
    focusRevision: focus.revision,
    revisions: receipts.length,
    files: files.length,
    bytes: files.reduce((total, file) => total + file.bytes, 0),
    missingImages: manifest.missingImages,
  };
}

/**
 * Verify a handover bundle fingerprint-by-fingerprint and import it into a
 * local vault, then validate the receipt chain and replay the focus revision
 * against the imported originals and pinned availability decisions.
 */
export async function receiveHandover(vault, bundleDirectory) {
  const bundle = resolve(bundleDirectory);
  const manifest = await readManifest(bundle);
  for (const entry of manifest.files) {
    safeRelativePath(entry.path);
    const bytes = await readFile(join(bundle, entry.path));
    requireEvidence(bytes.length === entry.bytes && sha256(bytes) === entry.sha256,
      'EVIDENCE_INTEGRITY', `handover file ${entry.path} failed its fingerprint`);
  }

  let importedMaterials = false;
  for (const entry of manifest.files) {
    const bytes = await readFile(join(bundle, entry.path));
    if (entry.path === 'symbol-materials.json') {
      const registry = JSON.parse(bytes.toString('utf8'));
      await vault.symbolCatalog.mergeMaterials(registry);
      importedMaterials = true;
      continue;
    }
    const parts = entry.path.split('/');
    if (parts[0] === 'objects' && parts.length === 3) {
      const [, type, digest] = parts;
      requireEvidence(BUNDLE_OBJECT_TYPES.has(type), 'EVIDENCE_INTEGRITY', `unexpected bundle object type ${type}`);
      const stored = await vault.writeObject(type, bytes);
      requireEvidence(stored === digest, 'EVIDENCE_INTEGRITY',
        `imported object ${entry.path} is not content-addressed correctly`);
      continue;
    }
    if (parts[0] === 'cases' && parts.length === 3) {
      const [, caseId, fileName] = parts;
      requireEvidence(caseId === manifest.caseId && /^\d{4}\.json$/.test(fileName),
        'EVIDENCE_INTEGRITY', `unexpected receipt path ${entry.path}`);
      const target = join(vault.caseDirectory(caseId), fileName);
      const created = await publishFile(target, bytes);
      if (!created) {
        const existing = await readMaybe(target, 2048, 'case receipt');
        requireEvidence(existing && sha256(existing) === entry.sha256, 'EVIDENCE_INTEGRITY',
          `receipt ${entry.path} conflicts with the local case history`);
      }
      continue;
    }
    throw new EvidenceError('EVIDENCE_INTEGRITY', `handover entry has an unsupported layout ${entry.path}`);
  }

  const records = await vault.history(manifest.caseId);
  requireEvidence(records.length >= manifest.receipts.length, 'EVIDENCE_INTEGRITY',
    'imported receipt chain is incomplete');
  const focusRevision = manifest.focusRevision ?? records.at(-1).revision;
  const replay = await vault.replay(manifest.caseId, focusRevision);
  const materials = await verifyVaultMaterials(vault, { caseId: manifest.caseId, revision: focusRevision });
  return {
    received: true,
    bundle,
    caseId: manifest.caseId,
    focusRevision,
    revisions: records.length,
    files: manifest.files.length,
    importedMaterials,
    missingImages: manifest.missingImages ?? [],
    replay: { replayed: replay.replayed, outcome: replay.outcome, receipt: replay.receipt },
    materials,
  };
}

function frameKey(entry, frameIndex) {
  return `${entry.seq}:${frameIndex}`;
}

/**
 * Produce the independent handover report for one fixed revision.
 *
 * Three layers are kept separate:
 *  - recorded: what the revision's own sealed report and pinned replay
 *    establish at archive time (later materials never rewrite this);
 *  - original: a fresh attribution from the case's original ELF bytes;
 *  - materials: cryptographic applicability checks of the attached packs.
 * Each frame is then labelled with the evidence basis the receiving station
 * can actually stand behind: confirmed case material, re-derived original
 * evidence, or unverifiable.
 */
export async function buildHandoverAudit(vault, caseId, revision = null) {
  const { receipt, report } = await vault.read(caseId, revision);
  const replay = await vault.replay(caseId, receipt.revision);
  const captureBytes = await vault.readObject('capture', receipt.capture);

  // Layer 1: fixed-revision truth, including the archived availability pins.
  const pinnedView = vault.symbolCatalog.view(report.sources);
  const recordedLedger = await frameLedger(captureBytes, pinnedView);
  const recordedOrigins = pinnedView.origins();

  // Layer 2a: receiver pipeline using the attached materials when usable.
  const materialView = vault.symbolCatalog.view(null);
  const materialLedger = await frameLedger(captureBytes, materialView);
  const materialOrigins = materialView.origins();
  const materialBySeq = new Map(materialLedger.entries.map(entry => [entry.seq, entry]));

  // Layer 2b: independent re-derivation straight from original ELF bytes,
  // on a fresh catalog so a cached material index cannot short-circuit it.
  const originalCatalog = new ImageCatalog(vault.rootPath);
  const originalView = originalCatalog.view(null, { useMaterials: false });
  const originalLedger = await frameLedger(captureBytes, originalView);
  const originalBySeq = new Map(originalLedger.entries.map(entry => [entry.seq, entry]));

  const materialChecks = await verifyVaultMaterials(vault, { caseId, revision: receipt.revision });
  const materialState = new Map(materialChecks.materials.map(check => [check.image, check]));

  const frames = [];
  const basisCounts = { 'case-confirmed-material': 0, 're-derived-from-original-elf': 0, unverifiable: 0 };
  let recordedAttributed = 0;
  let recordedMissing = 0;
  let newlyResolvable = 0;

  for (const entry of recordedLedger.entries) {
    const materialEntry = materialBySeq.get(entry.seq);
    const originalEntry = originalBySeq.get(entry.seq);
    entry.frames.forEach((recordedFrame, frameIndex) => {
      const materialFrame = materialEntry?.frames[frameIndex] ?? null;
      const originalFrame = originalEntry?.frames[frameIndex] ?? null;
      const image = recordedFrame.image ?? originalFrame?.image ?? materialFrame?.image ?? null;
      const check = image ? materialState.get(image) ?? null : null;
      const state = check?.state ?? 'not-prepared';
      const wasAttributed = !recordedFrame.reason;
      if (wasAttributed) recordedAttributed += 1;
      else recordedMissing += 1;

      const originalSymbol = originalFrame && !originalFrame.reason ? originalFrame.symbol : null;
      const materialSymbol = materialFrame && !materialFrame.reason ? materialFrame.symbol : null;
      const agrees = originalSymbol !== null && materialSymbol !== null
        ? originalSymbol === materialSymbol &&
          originalFrame.symbolStart === materialFrame.symbolStart
        : null;

      let basis;
      if (originalSymbol !== null && state === 'verified' &&
        materialOrigins[image] === 'prepared-index' && agrees === true) {
        basis = 'case-confirmed-material';
      } else if (originalSymbol !== null) {
        basis = 're-derived-from-original-elf';
      } else {
        basis = 'unverifiable';
      }
      basisCounts[basis] += 1;
      if (!wasAttributed && originalSymbol !== null) newlyResolvable += 1;

      frames.push({
        key: frameKey(entry, frameIndex),
        seq: entry.seq,
        phase: entry.phase,
        weight: entry.weight,
        frameIndex,
        role: recordedFrame.role,
        pc: recordedFrame.pc,
        lookup: recordedFrame.lookup,
        image,
        mapping: recordedFrame.mapping ?? null,
        recorded: wasAttributed ? {
          attributed: true,
          symbol: recordedFrame.symbol,
          symbolStart: recordedFrame.symbolStart,
          symbolEnd: recordedFrame.symbolEnd,
          symbolOffset: recordedFrame.symbolOffset,
          buildId: recordedFrame.buildId ?? null,
          origin: recordedOrigins[image] ?? null,
        } : { attributed: false, reason: recordedFrame.reason },
        verification: {
          basis,
          reason: originalFrame?.reason ?? materialFrame?.reason ?? recordedFrame.reason ?? null,
          materialState: state,
          materialDetail: check?.detail ?? null,
          materialOrigin: materialOrigins[image] ?? null,
          materialSymbol,
          originalSymbol,
          evidenceAgrees: agrees,
        },
      });
    });
  }

  return {
    schema: 1,
    kind: 'airbench-handover-audit',
    caseId,
    revision: receipt.revision,
    receipt: receipt.digest,
    run: receipt.run,
    release: receipt.release,
    integrity: {
      replayVerified: replay.replayed === true,
      resultDigest: receipt.result,
      recomputedOutcome: replay.outcome,
    },
    policyDigest: report.policyDigest,
    seal: report.seal,
    phaseSummaries: report.qualification.phases.map(phase => ({
      id: phase.id,
      profile: phase.profile,
      outcome: phase.outcome,
      reasons: phase.reasons,
      observed: phase.observed,
      lost: phase.lost,
      resolved: phase.resolved,
      completeStacks: phase.completeStacks,
      rates: phase.rates,
      watch: phase.watch,
    })),
    materials: materialChecks,
    inventoryBasis: recordedLedger.structure,
    frames,
    summary: {
      sampleRecords: recordedLedger.entries.length,
      frames: frames.length,
      recordedAttributed,
      recordedMissing,
      newlyResolvableAfterArchive: newlyResolvable,
      basisCounts,
      materialCounts: materialChecks.counts,
    },
  };
}
