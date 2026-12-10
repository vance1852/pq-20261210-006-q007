import { writeFile } from 'node:fs/promises';
import { EvidenceError, jsonBytes, requireEvidence } from '../common/contracts.js';
import { CaseVault, MAX_REVISIONS, reviewSummary } from '../vault/cases.js';
import { prepareVaultMaterials } from '../vault/materials.js';
import { buildHandoverAudit, packHandover, receiveHandover } from '../vault/handover.js';

const usage = `Airbench ground-rig evidence review

Usage:
  node bin/airbench.js --vault DIRECTORY register ELF
  node bin/airbench.js --vault DIRECTORY commit CASE EXPECTED_REVISION CAPTURE POLICY
  node bin/airbench.js --vault DIRECTORY history CASE
  node bin/airbench.js --vault DIRECTORY show CASE [REVISION]
  node bin/airbench.js --vault DIRECTORY inspect CASE [REVISION]
  node bin/airbench.js --vault DIRECTORY replay CASE [REVISION]
  node bin/airbench.js --vault DIRECTORY trace CASE REVISION FIRST_SEQUENCE LAST_SEQUENCE
  node bin/airbench.js --vault DIRECTORY compare BASE_CASE BASE_REVISION CANDIDATE_CASE CANDIDATE_REVISION
  node bin/airbench.js --vault DIRECTORY prepare [CASE] [REVISION]
  node bin/airbench.js --vault DIRECTORY handover CASE BUNDLE_DIRECTORY [REVISION]
  node bin/airbench.js --vault DIRECTORY receive BUNDLE_DIRECTORY
  node bin/airbench.js --vault DIRECTORY audit CASE [REVISION] [REPORT_FILE]

Revision 0 is the expected revision for a new case. A comparison uses two explicit revisions.
Show returns phase decisions. Inspect returns the full attribution evidence.
prepare builds compact symbol query materials for all registered ELFs (or one case revision);
handover packs the case chain, originals, receipts and materials into a transfer directory;
receive verifies and imports a bundle on the receiving workstation;
audit reports per-frame evidence provenance: confirmed case material, re-derived original
evidence, or unverifiable, while keeping each fixed revision's recorded gaps unchanged.
`;

function revision(value, optional = false, zeroAllowed = false) {
  if (optional && value === undefined) return null;
  requireEvidence(typeof value === 'string' && /^(0|[1-9][0-9]{0,3})$/.test(value) &&
    Number(value) >= (zeroAllowed ? 0 : 1) && Number(value) <= MAX_REVISIONS,
  'USAGE', zeroAllowed ? 'invalid expected revision' : 'invalid revision');
  return Number(value);
}

const counts = new Map([
  ['register', [1, 1]],
  ['commit', [4, 4]],
  ['history', [1, 1]],
  ['show', [1, 2]],
  ['inspect', [1, 2]],
  ['replay', [1, 2]],
  ['trace', [4, 4]],
  ['compare', [4, 4]],
  ['prepare', [0, 2]],
  ['handover', [2, 3]],
  ['receive', [1, 1]],
  ['audit', [1, 3]],
]);

function readCommand(args) {
  const [option, directory, command, ...values] = args;
  requireEvidence(option === '--vault' && !!directory && counts.has(command), 'USAGE', usage);
  const [min, max] = counts.get(command);
  requireEvidence(values.length >= min && values.length <= max && values.every(Boolean), 'USAGE', usage);
  return { vault: new CaseVault(directory), command, values };
}

async function run(args) {
  const { vault, command, values: [first, second, third, fourth] } = readCommand(args);
  switch (command) {
    case 'register':
      return vault.register(first);
    case 'commit':
      return vault.commit(first, revision(second, false, true), third, fourth);
    case 'history':
      return { caseId: first, records: await vault.history(first) };
    case 'show': {
      const { receipt, report } = await vault.read(first, revision(second, true));
      return reviewSummary(receipt, report);
    }
    case 'inspect':
      return vault.read(first, revision(second, true));
    case 'replay':
      return vault.replay(first, revision(second, true));
    case 'trace':
      requireEvidence(/^[1-9][0-9]{0,4}$/.test(third) && /^[1-9][0-9]{0,4}$/.test(fourth),
        'USAGE', 'trace sequence bounds must be positive integers');
      return vault.trace(first, revision(second), Number(third), Number(fourth));
    case 'compare':
      return vault.compare(first, revision(second), third, revision(fourth));
    case 'prepare':
      return prepareVaultMaterials(vault, {
        caseId: first ?? null,
        revision: second === undefined ? null : revision(second),
      });
    case 'handover':
      return packHandover(vault, first, second, {
        revision: third === undefined ? null : revision(third),
      });
    case 'receive':
      return receiveHandover(vault, first);
    case 'audit': {
      const audit = await buildHandoverAudit(vault, first, revision(second, true));
      if (third) {
        await writeFile(third, jsonBytes(audit), { mode: 0o600 });
        return {
          caseId: audit.caseId,
          revision: audit.revision,
          receipt: audit.receipt,
          auditFile: third,
          integrity: audit.integrity,
          summary: audit.summary,
          materials: audit.materials.counts,
        };
      }
      return audit;
    }
  }
}

try {
  const args = process.argv.slice(2);
  if (args.length === 1 && args[0] === '--help') process.stdout.write(usage);
  else process.stdout.write(JSON.stringify(await run(args), null, 2) + '\n');
} catch (error) {
  const code = error instanceof EvidenceError ? error.code : error.code || 'INTERNAL_ERROR';
  process.stderr.write(JSON.stringify({ error: code, detail: error.message }) + '\n');
  process.exitCode = code === 'USAGE' ? 2 : 1;
}
