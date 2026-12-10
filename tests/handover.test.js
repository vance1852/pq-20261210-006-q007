import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { sha256 } from '../common/contracts.js';
import { CaseVault } from '../vault/cases.js';
import { buildHandoverAudit, packHandover, receiveHandover } from '../vault/handover.js';
import { verifyVaultMaterials } from '../vault/materials.js';
import { buildIndexFromElfBytes } from '../images/index.js';
import { makeCapture, makeHeader, makePolicy, sample } from '../samples/rig.js';
import { elfBytes, logicalMap, logicalPc } from '../samples/synthetic-elf.js';

const cli = fileURLToPath(new URL('../bin/airbench.js', import.meta.url));

async function makeLab(t) {
  const directory = await mkdtemp(join(tmpdir(), 'airbench-handover-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const binaryBytes = elfBytes();
  const image = sha256(binaryBytes);
  const binary = join(directory, 'rig.so');
  await writeFile(binary, binaryBytes);
  const policy = join(directory, 'policy.json');
  await writeFile(policy, JSON.stringify(makePolicy({ minObserved: 1 })));
  const capture = join(directory, 'run.ndjson');
  const data = makeCapture(makeHeader('hand-run', 'v1'), [
    { kind: 'snapshot', mappings: [logicalMap(image)] },
    { kind: 'begin', phase: 'stabilize' },
    sample(logicalPc(16), 3),
    sample(logicalPc(32), 5, [logicalPc(48)]),
    { kind: 'end', phase: 'stabilize' },
  ]);
  await writeFile(capture, data);
  const vaultA = new CaseVault(join(directory, 'station-a', 'vault'));
  return { directory, binaryBytes, image, binary, policy, capture, vaultA };
}

test('handover pack/receive preserves fixed revisions and labels every frame evidence basis', async t => {
  const env = await makeLab(t);
  const { directory, image, binary, policy, capture, vaultA } = env;

  // Revision 1 is archived before the ELF arrives: its frames are documented gaps.
  const first = await vaultA.commit('handcase', 0, capture, policy);
  assert.equal(first.outcome, 'hold');
  assert.deepEqual(first.sources, [{ digest: image, available: false, buildId: null }]);
  const rev1A = await vaultA.read('handcase', 1);
  assert.equal(rev1A.report.sources[0].available, false);

  // The original ELF and its prepared query material arrive; revision 2 is a new revision.
  const registration = await vaultA.register(binary);
  assert.equal(registration.digest, image);
  const second = await vaultA.commit('handcase', 1, capture, policy);
  assert.equal(second.revision, 2);
  assert.equal(second.outcome, 'pass');
  assert.equal(second.sources[0].available, true);
  assert.equal(second.sources[0].buildId, 'ab'.repeat(16));

  // Pack the whole case chain with originals and materials.
  const bundle = join(directory, 'bundle');
  const packed = await packHandover(vaultA, 'handcase', bundle);
  assert.equal(packed.revisions, 2);
  assert.equal(packed.focusRevision, 2);
  assert.deepEqual(packed.missingImages, []);
  const manifest = JSON.parse(await readFile(join(bundle, 'HANDOVER.json'), 'utf8'));
  assert.equal(manifest.kind, 'airbench-handover-bundle');
  assert.ok(manifest.files.some(file => file.path === join('cases', 'handcase', '0001.json')));
  assert.ok(manifest.files.some(file => file.path === join('objects', 'images', image)));
  assert.ok(manifest.files.some(file => file.path === 'symbol-materials.json'));
  const indexEntry = manifest.files.find(file => file.path.startsWith(join('objects', 'index')));
  assert.ok(indexEntry);

  // Receive on a different workstation into an empty vault.
  const vaultB = new CaseVault(join(directory, 'station-b', 'vault'));
  const received = await receiveHandover(vaultB, bundle);
  assert.equal(received.received, true);
  assert.equal(received.revisions, 2);
  assert.equal(received.focusRevision, 2);
  assert.equal(received.replay.outcome, 'pass');
  const imageCheck = received.materials.materials.find(item => item.image === image);
  assert.equal(imageCheck.state, 'verified');

  // The received chain replays the old missing revision with its original receipt.
  const replay1B = await vaultB.replay('handcase', 1);
  assert.equal(replay1B.receipt, rev1A.receipt.digest);
  const rev1B = await vaultB.read('handcase', 1);
  assert.deepEqual(rev1B.report.sources, [{ digest: image, available: false, buildId: null }]);

  // Audit the old revision: historical layer still says the three frames were gaps,
  // while the current verification layer can now confirm them via case materials.
  const audit1 = await buildHandoverAudit(vaultB, 'handcase', 1);
  assert.equal(audit1.integrity.replayVerified, true);
  assert.equal(audit1.phaseSummaries[0].outcome, 'hold');
  assert.equal(audit1.summary.frames, 3);
  assert.equal(audit1.summary.recordedAttributed, 0);
  assert.equal(audit1.summary.recordedMissing, 3);
  assert.equal(audit1.summary.newlyResolvableAfterArchive, 3);
  assert.deepEqual(audit1.summary.basisCounts, {
    'case-confirmed-material': 3,
    're-derived-from-original-elf': 0,
    unverifiable: 0,
  });
  for (const row of audit1.frames) {
    assert.equal(row.recorded.attributed, false);
    assert.equal(row.recorded.reason, 'image-unavailable');
    assert.equal(row.verification.basis, 'case-confirmed-material');
    assert.equal(row.verification.materialState, 'verified');
    assert.equal(row.verification.originalSymbol, row.verification.materialSymbol);
    assert.equal(row.verification.evidenceAgrees, true);
  }
  // The inventory sequence basis (snapshot + phase boundaries + seal) is retained.
  const kinds = audit1.inventoryBasis.map(row => row.kind);
  assert.deepEqual(kinds, ['snapshot', 'begin', 'end', 'seal']);
  assert.equal(audit1.inventoryBasis[0].mappings[0].image, image);

  // Audit the new revision: frames were already trusted and stay so.
  const audit2 = await buildHandoverAudit(vaultB, 'handcase', 2);
  assert.equal(audit2.summary.recordedAttributed, 3);
  assert.equal(audit2.summary.recordedMissing, 0);
  assert.deepEqual(audit2.summary.basisCounts['case-confirmed-material'], 3);
  const leafNames = audit2.frames.map(row => row.recorded.symbol).sort();
  assert.deepEqual(leafNames, ['rig_fuse', 'rig_trim', 'rig_trim']);

  // Re-auditing never mutates the archived revision result.
  const afterAudit = await vaultB.read('handcase', 1);
  assert.equal(afterAudit.receipt.digest, rev1A.receipt.digest);
  assert.equal(afterAudit.report.resultDigest ?? afterAudit.receipt.result, rev1A.receipt.result);
});

test('foreign or incomplete materials are detected and fall back to original ELF evidence', async t => {
  const env = await makeLab(t);
  const { directory, image, binary, policy, capture, vaultA } = env;
  await vaultA.commit('handcase', 0, capture, policy);
  await vaultA.register(binary);
  await vaultA.commit('handcase', 1, capture, policy);
  const bundle = join(directory, 'bundle');
  await packHandover(vaultA, 'handcase', bundle);
  const vaultB = new CaseVault(join(directory, 'station-b', 'vault'));
  await receiveHandover(vaultB, bundle);

  // Replace the attached material with one built from a different build.
  const foreignBytes = elfBytes({
    identity: 0xde,
    customSymbols: [{ name: 'replacement_fn', offset: 16, size: 16 }],
  });
  const foreignDigest = sha256(foreignBytes);
  const foreignIndex = buildIndexFromElfBytes(foreignBytes, foreignDigest);
  const foreignContainer = foreignIndex.toContainer();
  const foreignObjectDigest = await vaultB.writeObject('index', foreignContainer);
  const registry = await vaultB.symbolCatalog.readMaterialsRegistry();
  registry.materials[image].index = foreignObjectDigest;
  await vaultB.symbolCatalog.writeMaterialsRegistry(registry);
  vaultB.symbolCatalog.resetQueryCache();

  const checks = await verifyVaultMaterials(vaultB, { caseId: 'handcase', revision: 2 });
  assert.equal(checks.materials.find(item => item.image === image).state, 'wrong-build');

  const audit = await buildHandoverAudit(vaultB, 'handcase', 2);
  for (const row of audit.frames) {
    assert.equal(row.verification.materialState, 'wrong-build');
    assert.equal(row.verification.basis, 're-derived-from-original-elf');
    // The original ELF still yields the correct function independently.
    assert.ok(['rig_fuse', 'rig_trim'].includes(row.verification.originalSymbol));
  }
  // The fixed revision still replays and keeps its receipt.
  assert.equal((await vaultB.replay('handcase', 2)).replayed, true);

  // Losing the index objects entirely leaves original-ELF re-derivation working.
  const vaultC = new CaseVault(join(directory, 'station-c', 'vault'));
  await receiveHandover(vaultC, bundle);
  const indexDir = vaultC.symbolCatalog.indexDirectory;
  const { readdir, unlink } = await import('node:fs/promises');
  for (const name of await readdir(indexDir)) await unlink(join(indexDir, name));
  const registryC = await vaultC.symbolCatalog.readMaterialsRegistry();
  for (const entry of Object.values(registryC.materials)) entry.index = 'a'.repeat(64);
  await vaultC.symbolCatalog.writeMaterialsRegistry(registryC);
  vaultC.symbolCatalog.resetQueryCache();
  const lost = await verifyVaultMaterials(vaultC, { caseId: 'handcase', revision: 2 });
  assert.equal(lost.materials.find(item => item.image === image).state, 'missing-index');
  const auditC = await buildHandoverAudit(vaultC, 'handcase', 2);
  assert.ok(auditC.summary.basisCounts['re-derived-from-original-elf'] >= 3);
  assert.equal((await vaultC.replay('handcase', 2)).replayed, true);
});

test('a tampered bundle is rejected before importing anything', async t => {
  const env = await makeLab(t);
  const { directory, image, binary, policy, capture, vaultA } = env;
  await vaultA.commit('handcase', 0, capture, policy);
  await vaultA.register(binary);
  await vaultA.commit('handcase', 1, capture, policy);
  const bundle = join(directory, 'bundle');
  await packHandover(vaultA, 'handcase', bundle);
  const imagePath = join(bundle, 'objects', 'images', image);
  const original = await readFile(imagePath);
  await writeFile(imagePath, Buffer.concat([original.subarray(0, 100), Buffer.from([0xff]), original.subarray(101)]));
  const vaultB = new CaseVault(join(directory, 'station-b', 'vault'));
  await assert.rejects(receiveHandover(vaultB, bundle), { code: 'EVIDENCE_INTEGRITY', message: /fingerprint/ });
  const { readdir } = await import('node:fs/promises');
  await assert.rejects(readdir(join(directory, 'station-b', 'vault')), { code: 'ENOENT' });
});

test('the CLI exposes prepare, handover, receive and audit with a report file', async t => {
  const env = await makeLab(t);
  const { directory, binary, policy, capture } = env;
  const vaultA = join(directory, 'cli-a-vault');
  const vaultB = join(directory, 'cli-b-vault');
  const call = (...args) => JSON.parse(execFileSync(process.execPath, [cli, '--vault', ...args],
    { encoding: 'utf8', timeout: 20000 }));
  const registration = call(vaultA, 'register', binary);
  assert.equal(registration.symbolCount, 3);
  const committed = call(vaultA, 'commit', 'cli-case', '0', capture, policy);
  assert.equal(committed.outcome, 'pass');
  const prepared = call(vaultA, 'prepare');
  assert.equal(prepared.images, 1);
  const bundle = join(directory, 'cli-bundle');
  const packed = call(vaultA, 'handover', 'cli-case', bundle);
  assert.equal(packed.focusRevision, 1);
  const received = call(vaultB, 'receive', bundle);
  assert.equal(received.received, true);
  assert.equal(received.materials.counts.verified, 1);
  const reportFile = join(directory, 'audit.json');
  const summary = call(vaultB, 'audit', 'cli-case', '1', reportFile);
  assert.equal(summary.caseId, 'cli-case');
  assert.equal(summary.summary.recordedAttributed, 3);
  const audit = JSON.parse(await readFile(reportFile, 'utf8'));
  assert.equal(audit.kind, 'airbench-handover-audit');
  assert.equal(audit.summary.basisCounts['case-confirmed-material'], 3);
  assert.equal(audit.phaseSummaries[0].outcome, 'pass');
});
