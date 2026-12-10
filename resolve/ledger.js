import { hex } from '../common/contracts.js';
import { MappingEpochs } from '../capture/epochs.js';
import { readCapture } from '../capture/protocol.js';
import { resolveFrames } from './attribution.js';

const STRUCTURAL_KINDS = new Set(['capture', 'snapshot', 'map', 'unmap', 'gap', 'begin', 'end', 'seal']);

function mappingBasis(mapping) {
  return {
    id: mapping.id,
    image: mapping.image,
    start: hex(mapping.start),
    end: hex(mapping.end),
    offset: hex(mapping.offset),
  };
}

/**
 * Walk a sealed capture exactly like attributeCapture() but retain the full
 * per-frame evidence for every sample (not just phase aggregates).  The same
 * epoch timeline and resolver are used, so ledger rows agree with archived
 * attribution and with trace windows.  Also returns the structural event
 * sequence basis needed to audit inventory gaps and same-address replacement.
 */
export async function frameLedger(bytes, images) {
  const { header, events } = readCapture(bytes);
  const epochs = new MappingEpochs();
  const entries = [];
  const structure = [];
  let seal = null;
  for (const event of events) {
    epochs.accept(event);
    if (event.kind === 'sample') {
      const frames = await resolveFrames(event.frames, header, epochs, images);
      entries.push({ seq: event.seq, phase: event.phase, weight: event.weight, frames });
      continue;
    }
    if (!STRUCTURAL_KINDS.has(event.kind)) continue;
    const row = { seq: event.seq, kind: event.kind, phase: event.phase ?? null };
    if (event.kind === 'snapshot') row.mappings = event.mappings.map(mappingBasis);
    else if (event.kind === 'map') row.mapping = mappingBasis(event.mapping);
    else if (event.kind === 'unmap') row.id = event.id;
    else if (event.kind === 'gap') row.lostSamples = event.lostSamples;
    else if (event.kind === 'seal') {
      row.observed = event.samples;
      row.lostSamples = event.lostSamples;
      seal = event.seq;
    }
    structure.push(row);
  }
  return { header, seal, entries, structure };
}
