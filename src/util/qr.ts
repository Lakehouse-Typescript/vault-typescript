import { crc32, deflateSync } from "node:zlib";

/** QR codes (ISO/IEC 18004) of bytes with error correction level M, and a PNG of them. */

const ECC_PER_BLOCK = [10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28];
const BLOCKS = [1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49];

/** Square of dark (1) and light (0) modules, row by row. */
export interface QrCode {
  readonly size: number;
  readonly modules: Uint8Array;
}

export class QrError extends Error {
  override readonly name = "QrError";
}

function alignmentPositions(version: number): number[] {
  if (version === 1) return [];
  const count = Math.floor(version / 7) + 2;
  const last = version * 4 + 10;
  const step = version === 32 ? 26 : Math.ceil((last - 6) / (count - 1) / 2) * 2;
  return [6, ...Array.from({ length: count - 1 }, (_, i) => last - step * (count - 2 - i))];
}

/** Codewords that fit next to the fixed patterns. */
function rawCodewords(version: number): number {
  const size = version * 4 + 17;
  const align = alignmentPositions(version).length;
  let bits = size * size - 3 * 64 - 31 - 2 * (size - 16);
  if (align > 0) bits -= (align * align - 3) * 25 - 2 * (align - 2) * 5;
  if (version >= 7) bits -= 36;
  return Math.floor(bits / 8);
}

function dataCodewords(version: number): number {
  return rawCodewords(version) - ECC_PER_BLOCK[version - 1]! * BLOCKS[version - 1]!;
}

// ---- Reed-Solomon over GF(256) with the polynomial 0x11d --------------------------------------------------------

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
for (let i = 0, x = 1; i < 255; i++) {
  EXP[i] = EXP[i + 255] = x;
  LOG[x] = i;
  x = (x << 1) ^ (x >= 128 ? 0x11d : 0);
}

const times = (a: number, b: number): number => (a === 0 || b === 0 ? 0 : EXP[LOG[a]! + LOG[b]!]!);

function generator(degree: number): Uint8Array {
  let poly = Uint8Array.of(1);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    poly.forEach((c, at) => {
      next[at]! ^= c;
      next[at + 1]! ^= times(c, EXP[i]!);
    });
    poly = next;
  }
  return poly;
}

function correction(data: Uint8Array, poly: Uint8Array): Uint8Array {
  const rest = new Uint8Array(data.length + poly.length - 1);
  rest.set(data);
  for (let i = 0; i < data.length; i++) {
    const lead = rest[i]!;
    if (lead !== 0) for (let j = 0; j < poly.length; j++) rest[i + j]! ^= times(poly[j]!, lead);
  }
  return rest.subarray(data.length);
}

/** Data with its error correction, blocks interleaved. */
function codewords(content: Uint8Array, version: number): Uint8Array {
  const capacity = dataCodewords(version);
  const data = new Uint8Array(capacity);
  const wide = version >= 10;
  // Mode 4 (bytes), the length, then the content shifted by half a byte.
  const head = wide ? [0x40 | (content.length >> 12), (content.length >> 4) & 0xff] : [0x40 | (content.length >> 4)];
  data.set(head);
  let at = head.length;
  let carry = (content.length & 15) << 4;
  for (const byte of content) {
    data[at++] = carry | (byte >> 4);
    carry = (byte & 15) << 4;
  }
  data[at++] = carry;
  for (let pad = 0xec; at < capacity; pad ^= 0xec ^ 0x11) data[at++] = pad;

  const count = BLOCKS[version - 1]!;
  const poly = generator(ECC_PER_BLOCK[version - 1]!);
  const short = Math.floor(capacity / count);
  const longBlocks = capacity % count;
  const blocks: Uint8Array[] = [];
  for (let i = 0, start = 0; i < count; i++) {
    const length = short + (i >= count - longBlocks ? 1 : 0);
    blocks.push(data.subarray(start, start + length));
    start += length;
  }
  const checks = blocks.map((block) => correction(block, poly));
  const out: number[] = [];
  for (let i = 0; i <= short; i++) for (const block of blocks) if (i < block.length) out.push(block[i]!);
  for (let i = 0; i < poly.length - 1; i++) for (const check of checks) out.push(check[i]!);
  return Uint8Array.from(out);
}

// ---- Layout -----------------------------------------------------------------------------------------------------

const MASKS: readonly ((x: number, y: number) => boolean)[] = [
  (x, y) => (x + y) % 2 === 0, (_x, y) => y % 2 === 0, (x) => x % 3 === 0, (x, y) => (x + y) % 3 === 0,
  (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0, (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
  (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0, (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
];

class Canvas {
  readonly size: number;
  readonly modules: Uint8Array;
  readonly fixed: Uint8Array;

  constructor(size: number) {
    this.size = size;
    this.modules = new Uint8Array(size * size);
    this.fixed = new Uint8Array(size * size);
  }

  set(x: number, y: number, dark: boolean): void {
    if (x < 0 || y < 0 || x >= this.size || y >= this.size) return;
    this.modules[y * this.size + x] = dark ? 1 : 0;
    this.fixed[y * this.size + x] = 1;
  }

  /** Concentric squares around a point; `light` names the rings that stay light. */
  rings(cx: number, cy: number, radius: number, light: readonly number[]): void {
    for (let dy = -radius; dy <= radius; dy++) {
      for (let dx = -radius; dx <= radius; dx++) this.set(cx + dx, cy + dy, !light.includes(Math.max(Math.abs(dx), Math.abs(dy))));
    }
  }
}

/** The mask number and the level, protected by a BCH code, next to the three finders. */
function drawFormat(canvas: Canvas, mask: number): void {
  const { size } = canvas;
  let rest = mask;
  for (let i = 0; i < 10; i++) rest = (rest << 1) ^ ((rest >> 9) * 0x537);
  const bits = ((mask << 10) | rest) ^ 0x5412;
  const bit = (i: number): boolean => ((bits >> i) & 1) === 1;
  for (let i = 0; i < 15; i++) {
    if (i < 8) canvas.set(size - 1 - i, 8, bit(i));
    else canvas.set(8, size - 15 + i, bit(i));
    if (i < 6) canvas.set(8, i, bit(i));
    else if (i < 8) canvas.set(8, i + 1, bit(i));
    else if (i === 8) canvas.set(7, 8, bit(i));
    else canvas.set(14 - i, 8, bit(i));
  }
  canvas.set(8, size - 8, true);
}

function drawVersion(canvas: Canvas, version: number): void {
  if (version < 7) return;
  let rest = version;
  for (let i = 0; i < 12; i++) rest = (rest << 1) ^ ((rest >> 11) * 0x1f25);
  const bits = (version << 12) | rest;
  for (let i = 0; i < 18; i++) {
    const dark = ((bits >> i) & 1) === 1;
    const far = canvas.size - 11 + (i % 3);
    const near = Math.floor(i / 3);
    canvas.set(far, near, dark);
    canvas.set(near, far, dark);
  }
}

function drawFixed(canvas: Canvas, version: number): void {
  const { size } = canvas;
  for (let i = 0; i < size; i++) {
    canvas.set(6, i, i % 2 === 0);
    canvas.set(i, 6, i % 2 === 0);
  }
  const centers = alignmentPositions(version);
  const last = centers.length - 1;
  centers.forEach((x, i) => centers.forEach((y, j) => {
    if (!((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0))) canvas.rings(x, y, 2, [1]);
  }));
  for (const [x, y] of [[3, 3], [size - 4, 3], [3, size - 4]] as const) canvas.rings(x, y, 4, [2, 4]);
  drawFormat(canvas, 0);
  drawVersion(canvas, version);
}

/** Fills the free modules in pairs of columns, up and down from the right. */
function drawData(canvas: Canvas, words: Uint8Array): void {
  const { size, modules, fixed } = canvas;
  let at = 0;
  for (let right = size - 1, up = true; right > 0; right -= 2, up = !up) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const y = up ? size - 1 - step : step;
      for (const x of [right, right - 1]) {
        if (fixed[y * size + x]) continue;
        if (at < words.length * 8) modules[y * size + x] = (words[at >> 3]! >> (7 - (at & 7))) & 1;
        at++;
      }
    }
  }
}

function applyMask(canvas: Canvas, mask: number): void {
  const flips = MASKS[mask]!;
  const { size, modules, fixed } = canvas;
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) if (!fixed[y * size + x] && flips(x, y)) modules[y * size + x]! ^= 1;
}

/** How hard a pattern is to read: long runs, blocks, shapes like a finder, too much of one shade. */
function penalty({ size, modules }: QrCode): number {
  let total = 0;
  const line = (start: number, step: number): void => {
    let run = 0;
    let history = 0;
    for (let i = 0; i < size; i++) {
      const dark = modules[start + i * step]!;
      if (i > 0 && dark === modules[start + (i - 1) * step]) run++;
      else run = 1;
      if (run === 5) total += 3;
      else if (run > 5) total++;
      history = ((history << 1) | dark) & 0x7ff;
      if (i >= 10 && (history === 0b10111010000 || history === 0b00001011101)) total += 40;
    }
  };
  let dark = 0;
  for (let i = 0; i < size; i++) {
    line(i * size, 1);
    line(i, size);
  }
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const at = y * size + x;
      const shade = modules[at]!;
      dark += shade;
      if (x > 0 && y > 0 && shade === modules[at - 1] && shade === modules[at - size] && shade === modules[at - size - 1]) total += 3;
    }
  }
  return total + Math.floor(Math.abs((dark * 100) / (size * size) - 50) / 5) * 10;
}

/** Makes the smallest code that holds the content, with the mask that reads best or a chosen one. */
export function encodeQr(content: string | Uint8Array, mask?: number): QrCode {
  const bytes = typeof content === "string" ? Buffer.from(content) : content;
  let version = 1;
  while (version <= 40 && dataCodewords(version) < bytes.length + (version >= 10 ? 3 : 2)) version++;
  if (version > 40) throw new QrError("content does not fit into a QR code");
  const canvas = new Canvas(version * 4 + 17);
  drawFixed(canvas, version);
  drawData(canvas, codewords(bytes, version));
  let best = mask ?? 0;
  if (mask === undefined) {
    let lowest = Infinity;
    for (let candidate = 0; candidate < MASKS.length; candidate++) {
      applyMask(canvas, candidate);
      drawFormat(canvas, candidate);
      const score = penalty(canvas);
      if (score < lowest) [lowest, best] = [score, candidate];
      applyMask(canvas, candidate);
    }
  }
  applyMask(canvas, best);
  drawFormat(canvas, best);
  return canvas;
}

function chunk(type: string, data: Uint8Array): Buffer {
  const body = Buffer.concat([Buffer.from(type, "latin1"), data]);
  const out = Buffer.alloc(body.length + 8);
  out.writeUInt32BE(data.length, 0);
  body.copy(out, 4);
  out.writeUInt32BE(crc32(body), body.length + 4);
  return out;
}

/** A square PNG in black and white. The code is scaled by a whole number and centered. */
export function qrPng(code: QrCode, pixels: number): Buffer {
  if (pixels < code.size) throw new QrError(`can not scale barcode to an image smaller than ${code.size}x${code.size}`);
  const scale = Math.floor(pixels / code.size);
  const margin = Math.floor((pixels - code.size * scale) / 2);
  const stride = Math.ceil(pixels / 8) + 1;
  const image = Buffer.alloc(stride * pixels, 0xff);
  for (let y = 0; y < pixels; y++) {
    const start = y * stride;
    image[start] = 0;
    const row = Math.floor((y - margin) / scale);
    if (y < margin || row >= code.size) continue;
    if (y > margin && (y - margin) % scale !== 0) {
      image.copyWithin(start, start - stride, start);
      continue;
    }
    for (let x = 0; x < code.size * scale; x++) {
      if (code.modules[row * code.size + Math.floor(x / scale)]) image[start + 1 + ((x + margin) >> 3)]! &= ~(0x80 >> ((x + margin) & 7));
    }
  }
  const header = Buffer.alloc(13);
  header.writeUInt32BE(pixels, 0);
  header.writeUInt32BE(pixels, 4);
  header[8] = 1;
  return Buffer.concat([Buffer.from("89504e470d0a1a0a", "hex"), chunk("IHDR", header), chunk("IDAT", deflateSync(image)), chunk("IEND", Buffer.alloc(0))]);
}
