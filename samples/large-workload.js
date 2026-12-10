// Construct the checkable large-symbol workload described by the Airbench
// field scenario: 36 own ELF images with about 16,000 defined functions each
// and 288 attributed observations, issued either component-by-component
// (contiguous) or in round-robin order.  Both captures carry the identical
// sample multiset and mapping set; only the event order differs, because the
// real event order carries mapping-switch evidence and must never be
// rearranged to buy speed.

const ALIGN = (value, alignment) => (value + alignment - 1) & ~(alignment - 1);

/**
 * Build a valid little-endian x86_64 ET_DYN ELF64 with N global FUNC
 * symbols in one executable LOAD segment and a unique GNU Build ID.
 * The file is intentionally compact (~1 MiB for N=16000) so the scale
 * harness stays fast and offline.
 */
export function buildLargeElf({ imageIndex = 0, symbols = 16000, funcSize = 32 } = {}) {
  const N = symbols;
  const textBytes = N * funcSize;
  const codeOff = 0x1000;
  const codeAddr = 0x1000n;

  const names = [];
  let strSize = 1;
  for (let j = 0; j < N; j++) {
    const name = `p${imageIndex}_fn${j}`;
    names.push(name);
    strSize += name.length + 1;
  }

  const noteOff = ALIGN(codeOff + textBytes, 4);
  const noteBytes = 12 + 4 + 20;
  const strOff = ALIGN(noteOff + noteBytes, 8);
  const symOff = ALIGN(strOff + strSize, 8);
  const symSize = (N + 1) * 24;
  const shstrText = '.shstrtab\0.text\0.strtab\0.symtab\0.shstrtab\0';
  const shstrNameOff = { '.shstrtab': 0, '.text': 10, '.strtab': 16, '.symtab': 24 };
  const shstrOff = symOff + symSize;
  const shOff = ALIGN(shstrOff + shstrText.length, 8);
  const shCount = 5;
  const total = shOff + shCount * 64;
  const bytes = Buffer.alloc(total);

  bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]); // ELF64 little-endian version 1
  bytes.writeUInt16LE(3, 16); // ET_DYN
  bytes.writeUInt16LE(62, 18); // EM_X86_64
  bytes.writeUInt32LE(1, 20); // EV_CURRENT
  bytes.writeBigUInt64LE(64n, 32); // e_phoff
  bytes.writeBigUInt64LE(BigInt(shOff), 40); // e_shoff
  bytes.writeUInt16LE(64, 52); // e_ehsize
  bytes.writeUInt16LE(56, 54); // e_phentsize
  bytes.writeUInt16LE(2, 56); // e_phnum
  bytes.writeUInt16LE(64, 58); // e_shentsize
  bytes.writeUInt16LE(shCount, 60); // e_shnum

  // Program header 0: PT_LOAD, R+X, covering the function text.
  let p = 64;
  bytes.writeUInt32LE(1, p + 0);
  bytes.writeUInt32LE(5, p + 4);
  bytes.writeBigUInt64LE(BigInt(codeOff), p + 8);
  bytes.writeBigUInt64LE(codeAddr, p + 16);
  bytes.writeBigUInt64LE(codeAddr, p + 24);
  bytes.writeBigUInt64LE(BigInt(textBytes), p + 32);
  bytes.writeBigUInt64LE(BigInt(textBytes), p + 40);
  bytes.writeBigUInt64LE(0x1000n, p + 48);

  // Program header 1: PT_NOTE with a per-image GNU Build ID.
  p = 120;
  bytes.writeUInt32LE(4, p + 0);
  bytes.writeBigUInt64LE(BigInt(noteOff), p + 8);
  bytes.writeBigUInt64LE(BigInt(noteBytes), p + 32);
  bytes.writeBigUInt64LE(1n, p + 48);
  bytes.writeUInt32LE(4, noteOff + 0);
  bytes.writeUInt32LE(20, noteOff + 4);
  bytes.writeUInt32LE(3, noteOff + 8);
  bytes.write('GNU\0', noteOff + 12);
  for (let k = 0; k < 20; k++) bytes[noteOff + 16 + k] = (imageIndex * 7 + k * 3 + 1) & 0xff;

  // .strtab
  bytes[strOff] = 0;
  let cursor = strOff + 1;
  const nameOffsets = [];
  for (const name of names) {
    nameOffsets.push(cursor - strOff);
    bytes.write(name, cursor);
    cursor += name.length;
    bytes[cursor++] = 0;
  }

  // .symtab: null entry followed by N global FUNC symbols.
  let s = symOff + 24;
  for (let j = 0; j < N; j++) {
    bytes.writeUInt32LE(nameOffsets[j], s + 0);
    bytes[s + 4] = (1 << 4) | 2; // STB_GLOBAL << 4 | STT_FUNC
    bytes.writeUInt16LE(1, s + 6); // st_shndx == .text
    bytes.writeBigUInt64LE(codeAddr + BigInt(j * funcSize), s + 8);
    bytes.writeBigUInt64LE(BigInt(funcSize), s + 16);
    s += 24;
  }

  bytes.write(shstrText, shstrOff);
  const writeSection = (index, name, type, flags, addr, off, size, link, entry) => {
    const o = shOff + index * 64;
    bytes.writeUInt32LE(shstrNameOff[name], o + 0);
    bytes.writeUInt32LE(type, o + 4);
    bytes.writeBigUInt64LE(BigInt(flags), o + 8);
    bytes.writeBigUInt64LE(BigInt(addr), o + 16);
    bytes.writeBigUInt64LE(BigInt(off), o + 24);
    bytes.writeBigUInt64LE(BigInt(size), o + 32);
    bytes.writeUInt32LE(link, o + 40);
    bytes.writeUInt32LE(0, o + 44);
    bytes.writeBigUInt64LE(8n, o + 48);
    bytes.writeBigUInt64LE(BigInt(entry), o + 56);
  };
  writeSection(0, '.shstrtab', 0, 0, 0, 0, 0, 0, 0);
  writeSection(1, '.text', 1, 6, codeAddr, codeOff, textBytes, 0, 0);
  writeSection(2, '.strtab', 3, 0, 0, strOff, strSize, 0, 0);
  writeSection(3, '.symtab', 2, 0, 0, symOff, symSize, 2, 24);
  writeSection(4, '.shstrtab', 3, 0, 0, shstrOff, shstrText.length, 0, 0);
  return bytes;
}

/**
 * Build the two compared captures.  Each image gets a 4 MiB aligned runtime
 * slot; every observation is one sampled PC plus optional return frames that
 * stay inside the same image.  In contiguous mode the 288 observations are
 * grouped 8 per image in image order; in rotation mode observation k targets
 * image k % 36.  The (image, function) multiset is identical across modes.
 */
export function buildWorkload({
  images = 36,
  symbols = 16000,
  observations = 288,
  stackFrames = 2,
  digestOf = null,
} = {}) {
  const elfs = [];
  const digests = [];
  // Lazy import keeps this module usable without the crypto helper cycle.
  for (let i = 0; i < images; i++) {
    const elf = buildLargeElf({ imageIndex: i, symbols });
    elfs.push(elf);
    digests.push(digestOf ? digestOf(elf) : sha256Hex(elf));
  }

  const BASE = 0x100000000n;
  const STEP = 0x400000n; // 4 MiB per image slot (text is ~512 KiB)
  const mappings = digests.map((image, i) => ({
    id: `img-${String(i).padStart(2, '0')}`,
    start: `0x${(BASE + BigInt(i) * STEP).toString(16)}`,
    end: `0x${(BASE + BigInt(i) * STEP + 0x100000n).toString(16)}`,
    offset: '0x1000',
    image,
  }));

  const header = profile => ({
    kind: 'capture',
    schema: 1,
    run: 'bench-run',
    release: 'bench-v1',
    rig: 'ground-a',
    workload: 'large-symbol-rotation',
    arch: 'x86_64',
    pageSize: 4096,
    periodNs: 500000,
    phases: [{ id: 'bench', profile }],
  });

  // The capture mapping start is the runtime address of file offset 0x1000
  // (the LOAD segment's p_offset, equal to its p_vaddr in this generator).
  // Function j therefore starts at mapping.start + j*funcSize.  Return frames
  // carry the post-call address (entry + 1); the resolver queries pc - 1.
  const pcFor = (imageIndex, functionIndex, byteOffset = 0n) =>
    `0x${(BASE + BigInt(imageIndex) * STEP + BigInt(functionIndex * 32) + byteOffset).toString(16)}`;

  const perImage = observations / images;
  function eventsFor(mode) {
    const events = [{ kind: 'snapshot', mappings }];
    events.push({ kind: 'begin', phase: 'bench' });
    for (let k = 0; k < observations; k++) {
      let imageIndex;
      let round;
      if (mode === 'contiguous') {
        imageIndex = Math.min(images - 1, Math.floor(k / perImage));
        round = k % perImage;
      } else {
        imageIndex = k % images;
        round = Math.floor(k / images);
      }
      const functionIndex = (round * 1999 + imageIndex * 13) % (symbols - 1);
      const frames = [{ pc: pcFor(imageIndex, functionIndex), role: 'pc' }];
      for (let f = 1; f < stackFrames; f++) {
        const caller = (functionIndex + 37 + f * 101) % symbols;
        frames.push({ pc: pcFor(imageIndex, caller, 1n), role: 'return' });
      }
      events.push({ kind: 'sample', weight: 1, frames });
    }
    events.push({ kind: 'end', phase: 'bench' });
    return events;
  }

  function captureBytes(profile, mode) {
    const events = eventsFor(mode);
    const records = [header(profile), ...events.map((event, index) => ({ ...event, seq: index + 1 }))];
    records.push({
      kind: 'seal',
      seq: events.length + 1,
      samples: observations,
      lostSamples: 0,
    });
    return Buffer.from(records.map(record => JSON.stringify(record)).join('\n') + '\n');
  }

  return {
    images, symbols, observations, stackFrames,
    elfs, digests, mappings,
    policy: {
      schema: 1,
      id: 'bench-screen',
      phases: [{
        phase: 'bench',
        minObserved: 1,
        maxLostBp: 10000,
        maxUnknownBp: 10000,
        minCompleteStackBp: 0,
        watch: [],
      }],
    },
    captureBytes,
  };
}

import { createHash } from 'node:crypto';
function sha256Hex(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

export const BENCHMARK_THRESHOLD_RATIO = 3;
export const BENCHMARK_MEMORY_LIMIT_MIB = 256;
export const BENCHMARK_OLD_SPACE_MIB = 128;
