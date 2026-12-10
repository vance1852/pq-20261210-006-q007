#!/usr/bin/env node
// Airbench scale benchmark: verifies that round-robin attribution stays within
// 3x of component-contiguous attribution for 36 ELFs x 16,000 functions and
// 288 observations, under the offline workstation budget
// (256 MiB process RSS, 128 MiB Node old generation).
//
// Usage:
//   node samples/benchmark.js [--images 36] [--symbols 16000] [--observations 288]
//                             [--frames 2] [--work DIR] [--cold] [--check]
//
// Exit code is non-zero when --check is given and a budget/ratio is missed.

import { spawn } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile, cp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CaseVault } from '../vault/cases.js';
import { ImageCatalog } from '../images/catalog.js';
import { attributeCapture } from '../resolve/attribution.js';
import {
  BENCHMARK_MEMORY_LIMIT_MIB, BENCHMARK_OLD_SPACE_MIB, BENCHMARK_THRESHOLD_RATIO, buildWorkload,
} from './large-workload.js';

const cliPath = fileURLToPath(new URL('../bin/airbench.js', import.meta.url));

function parseArgs(argv) {
  const options = { images: 36, symbols: 16000, observations: 288, frames: 2, cold: false, check: false };
  for (let i = 2; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--check') options.check = true;
    else if (arg === '--cold') options.cold = true;
    else if (arg === '--work') options.work = argv[++i];
    else if (arg.startsWith('--')) {
      const key = arg.slice(2);
      options[key] = Number(argv[++i]);
    }
  }
  return options;
}

function phaseFingerprint(report) {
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

function runCliCommit(vaultRoot, caseId, capturePath, policyPath, { cold = false } = {}) {
  return new Promise(resolve => {
    const started = performance.now();
    const child = spawn(process.execPath,
      [`--max-old-space-size=${BENCHMARK_OLD_SPACE_MIB}`, cliPath, '--vault', vaultRoot,
        'commit', caseId, '0', capturePath, policyPath],
      { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    let peakHwmKb = 0;
    child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.on('data', chunk => { stderr += chunk; });
    const poll = setInterval(() => {
      readFile(`/proc/${child.pid}/status`, 'utf8').then(status => {
        const match = status.match(/VmHWM:\s+(\d+)\s+kB/);
        if (match) peakHwmKb = Math.max(peakHwmKb, Number(match[1]));
      }).catch(() => {});
    }, 10);
    child.on('exit', code => {
      clearInterval(poll);
      const elapsedMs = performance.now() - started;
      let outcome = null;
      let receipt = null;
      try {
        const parsed = JSON.parse(stdout);
        outcome = parsed.outcome ?? null;
        receipt = parsed.receipt ?? null;
      } catch { /* stderr carries the diagnostic */ }
      resolve({
        mode: cold ? 'cold-parse' : 'materials',
        caseId,
        elapsedMs: Math.round(elapsedMs),
        exitCode: code,
        outcome,
        receipt,
        peakRssMiB: Number((peakHwmKb / 1024).toFixed(1)),
        stderr: stderr.trim().slice(0, 500),
      });
    });
  });
}

async function main() {
  const options = parseArgs(process.argv);
  const work = options.work ?? await mkdtemp(join(tmpdir(), 'airbench-bench-'));
  await mkdir(work, { recursive: true });
  const cleanup = !options.work;

  const genStart = performance.now();
  const workload = buildWorkload({
    images: options.images,
    symbols: options.symbols,
    observations: options.observations,
    stackFrames: options.frames,
  });
  const generateMs = Math.round(performance.now() - genStart);
  const imageBytesPerElf = workload.elfs[0].length;

  const vaultRoot = join(work, 'vault');
  const vault = new CaseVault(vaultRoot);
  const registerStart = performance.now();
  for (let i = 0; i < workload.elfs.length; i++) {
    const imagePath = join(work, `image-${String(i).padStart(2, '0')}.so`);
    await writeFile(imagePath, workload.elfs[i]);
    await vault.register(imagePath);
  }
  workload.elfs.length = 0; // registration and materials are durable; release generator buffers
  const registerMs = Math.round(performance.now() - registerStart);

  const policyPath = join(work, 'policy.json');
  await writeFile(policyPath, JSON.stringify(workload.policy));
  const contiguousPath = join(work, 'contiguous.ndjson');
  const rotationPath = join(work, 'rotation.ndjson');
  const contiguousBytes = workload.captureBytes('contiguous', 'contiguous');
  const rotationBytes = workload.captureBytes('rotation', 'rotation');
  await writeFile(contiguousPath, contiguousBytes);
  await writeFile(rotationPath, rotationBytes);

  // In-process attribution through fresh catalogs (each condition gets its
  // own query cache, mirroring separate archive processes).
  const inproc = {};
  for (const [label, bytes] of [['contiguous', contiguousBytes], ['rotation', rotationBytes]]) {
    const catalog = new ImageCatalog(vaultRoot);
    const started = performance.now();
    const report = await attributeCapture(bytes, catalog.view());
    inproc[label] = { elapsedMs: Math.round(performance.now() - started), fingerprint: phaseFingerprint(report) };
  }
  const sameAttribution = JSON.stringify(inproc.contiguous.fingerprint) ===
    JSON.stringify(inproc.rotation.fingerprint);
  const inprocRatio = inproc.rotation.elapsedMs / inproc.contiguous.elapsedMs;

  // Authoritative CLI measurements under the workstation memory cap.
  const cliContiguous = await runCliCommit(vaultRoot, 'bench-contiguous', contiguousPath, policyPath);
  const cliRotation = await runCliCommit(vaultRoot, 'bench-rotation', rotationPath, policyPath);
  const cliRatio = cliRotation.elapsedMs / cliContiguous.elapsedMs;

  let cold = null;
  if (options.cold) {
    const coldRoot = join(work, 'vault-cold');
    await mkdir(join(coldRoot, 'objects'), { recursive: true });
    await cp(join(vaultRoot, 'objects', 'images'), join(coldRoot, 'objects', 'images'), { recursive: true });
    cold = {
      contiguous: await runCliCommit(coldRoot, 'cold-contiguous', contiguousPath, policyPath, { cold: true }),
      rotation: await runCliCommit(coldRoot, 'cold-rotation', rotationPath, policyPath, { cold: true }),
    };
    cold.ratio = cold.rotation.elapsedMs / cold.contiguous.elapsedMs;
  }

  const memory = process.memoryUsage();
  const report = {
    scenario: {
      images: options.images,
      symbolsPerImage: options.symbols,
      observations: options.observations,
      stackFrames: options.frames,
      imageBytesPerElf,
      generatedMs: generateMs,
      registerAndPrepareMs: registerMs,
    },
    inProcess: {
      contiguousMs: inproc.contiguous.elapsedMs,
      rotationMs: inproc.rotation.elapsedMs,
      ratio: Number(inprocRatio.toFixed(2)),
      identicalAttribution: sameAttribution,
      selfRssMiB: Number((memory.rss / 1048576).toFixed(1)),
      selfHeapUsedMiB: Number((memory.heapUsed / 1048576).toFixed(1)),
    },
    cliUnderCap: {
      oldSpaceMiB: BENCHMARK_OLD_SPACE_MIB,
      contiguous: cliContiguous,
      rotation: cliRotation,
      ratio: Number(cliRatio.toFixed(2)),
      thresholdRatio: BENCHMARK_THRESHOLD_RATIO,
      memoryLimitMiB: BENCHMARK_MEMORY_LIMIT_MIB,
      rssWithinBudget: cliContiguous.peakRssMiB <= BENCHMARK_MEMORY_LIMIT_MIB &&
        cliRotation.peakRssMiB <= BENCHMARK_MEMORY_LIMIT_MIB,
    },
    coldParseFallback: cold,
    workDirectory: work,
  };

  console.log(JSON.stringify(report, null, 2));

  if (options.check) {
    const failures = [];
    if (!sameAttribution) failures.push('contiguous and rotation attribution maps differ');
    if (cliRatio > BENCHMARK_THRESHOLD_RATIO) failures.push(`CLI rotation ratio ${cliRatio.toFixed(2)} > ${BENCHMARK_THRESHOLD_RATIO}`);
    if (cliContiguous.exitCode !== 0 || cliRotation.exitCode !== 0) failures.push('a CLI commit failed');
    if (!report.cliUnderCap.rssWithinBudget) failures.push('CLI peak RSS exceeds 256 MiB');
    if (cold && cold.ratio > BENCHMARK_THRESHOLD_RATIO) failures.push(`cold ratio ${cold.ratio.toFixed(2)} > 3`);
    if (failures.length) {
      console.error(JSON.stringify({ check: 'FAIL', failures }, null, 2));
      process.exitCode = 1;
    } else {
      console.error(JSON.stringify({ check: 'PASS', ratio: report.cliUnderCap.ratio, rss: [cliContiguous.peakRssMiB, cliRotation.peakRssMiB] }));
    }
  }
  if (cleanup) await rm(work, { recursive: true, force: true });
}

main().catch(error => {
  console.error(JSON.stringify({ error: 'BENCHMARK_FAILED', detail: error.message, stack: error.stack }));
  process.exit(1);
});
