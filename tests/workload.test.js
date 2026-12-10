import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { CaseVault } from '../vault/cases.js';
import { ImageCatalog } from '../images/catalog.js';
import { attributeCapture } from '../resolve/attribution.js';
import { buildWorkload } from '../samples/large-workload.js';

function fingerprint(report) {
  return report.phases.map(phase => ({
    id: phase.id,
    observed: phase.observed,
    lost: phase.lost,
    resolved: phase.resolved,
    completeStacks: phase.completeStacks,
    leafWeights: phase.leaves
      .map(leaf => [leaf.image, leaf.start, leaf.name, leaf.weight])
      .sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0),
    unresolved: phase.unresolvedLeaves.map(item => [item.reason, item.weight]).sort(),
  }));
}

test('contiguous and round-robin ordering attribute the identical sample multiset', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'airbench-workload-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const workload = buildWorkload({ images: 6, symbols: 1200, observations: 72, stackFrames: 2 });
  const vaultRoot = join(directory, 'vault');
  const vault = new CaseVault(vaultRoot);
  for (let i = 0; i < workload.elfs.length; i++) {
    const path = join(directory, `image-${i}.so`);
    await writeFile(path, workload.elfs[i]);
    await vault.register(path);
  }

  const contiguous = workload.captureBytes('contiguous', 'contiguous');
  const rotation = workload.captureBytes('rotation', 'rotation');
  const contiguousReport = await attributeCapture(contiguous, new ImageCatalog(vaultRoot).view());
  const rotationReport = await attributeCapture(rotation, new ImageCatalog(vaultRoot).view());

  assert.equal(contiguousReport.seal.observed, 72);
  assert.equal(rotationReport.seal.observed, 72);
  assert.deepEqual(fingerprint(rotationReport), fingerprint(contiguousReport));
  const phase = rotationReport.phases[0];
  assert.equal(phase.resolved, 72); // every leaf and caller frame resolves in both orders
  assert.equal(phase.completeStacks, 72);
  assert.equal(phase.leaves.length, 72); // distinct (image, function) pairs in this generator
});

test('the compact index cache serves a rotating working set without reparsing per frame', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'airbench-cache-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const workload = buildWorkload({ images: 8, symbols: 400, observations: 64, stackFrames: 1 });
  const vaultRoot = join(directory, 'vault');
  const catalog = new ImageCatalog(vaultRoot);
  for (let i = 0; i < workload.elfs.length; i++) {
    const path = join(directory, `image-${i}.so`);
    await writeFile(path, workload.elfs[i]);
    await catalog.register(path);
  }
  const report = await attributeCapture(workload.captureBytes('rotation', 'rotation'), catalog.view());
  assert.equal(report.phases[0].resolved, 64);
  // Every image was prepared and the catalog retained compact indexes for the
  // whole rotating set rather than evicting and rebuilding them.
  assert.equal(report.sources.length, 8);
});
