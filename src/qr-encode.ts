// Pure TypeScript ISO/IEC 18004 QR Code encoder (Byte mode, ECC L & M, versions 1..40).

export type QrEccLevel = 'L' | 'M';

export interface QrMatrix {
  size: number;
  version: number;
  modules: Uint8Array; // 1 = dark, 0 = light
}

// Standard ISO/IEC 18004 alignment pattern center coordinates (versions 1..40).
const ALIGNMENT_POSITIONS: readonly (readonly number[])[] = [
  [],
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
  [6, 30, 54],
  [6, 32, 58],
  [6, 34, 62],
  [6, 26, 46, 66],
  [6, 26, 48, 70],
  [6, 26, 50, 74],
  [6, 30, 54, 78],
  [6, 30, 56, 82],
  [6, 30, 58, 86],
  [6, 34, 62, 90],
  [6, 28, 50, 72, 94],
  [6, 26, 50, 74, 98],
  [6, 30, 54, 78, 102],
  [6, 28, 54, 80, 106],
  [6, 32, 58, 84, 110],
  [6, 30, 58, 86, 114],
  [6, 34, 62, 90, 118],
  [6, 26, 50, 74, 98, 122],
  [6, 30, 54, 78, 102, 126],
  [6, 26, 52, 78, 104, 130],
  [6, 30, 56, 82, 108, 134],
  [6, 34, 60, 86, 112, 138],
  [6, 30, 58, 86, 114, 142],
  [6, 34, 62, 90, 118, 146],
  [6, 30, 54, 78, 102, 126, 150],
  [6, 24, 50, 76, 102, 128, 154],
  [6, 28, 54, 80, 106, 132, 158],
  [6, 32, 58, 84, 110, 136, 162],
  [6, 26, 54, 82, 110, 138, 166],
  [6, 30, 58, 86, 114, 142, 170]
];

// [count1, total1, data1, count2?, total2?, data2?] per version for ECC L and M.
type BlockSpec = readonly [number, number, number] | readonly [number, number, number, number, number, number];

const RS_BLOCKS_L: readonly BlockSpec[] = [
  [1, 26, 19],
  [1, 44, 34],
  [1, 70, 55],
  [1, 100, 80],
  [1, 134, 108],
  [2, 86, 68],
  [2, 98, 78],
  [2, 121, 97],
  [2, 146, 116],
  [2, 86, 68, 2, 87, 69],
  [4, 101, 81],
  [2, 116, 92, 2, 117, 93],
  [4, 133, 107],
  [3, 145, 115, 1, 146, 116],
  [5, 109, 87, 1, 110, 88],
  [5, 122, 98, 1, 123, 99],
  [1, 135, 107, 5, 136, 108],
  [5, 150, 120, 1, 151, 121],
  [3, 141, 113, 4, 142, 114],
  [3, 135, 107, 5, 136, 108],
  [4, 144, 116, 4, 145, 117],
  [2, 139, 111, 7, 140, 112],
  [4, 151, 121, 5, 152, 122],
  [6, 147, 117, 4, 148, 118],
  [8, 132, 106, 4, 133, 107],
  [10, 142, 114, 2, 143, 115],
  [8, 152, 122, 4, 153, 123],
  [3, 147, 117, 10, 148, 118],
  [7, 146, 116, 7, 147, 117],
  [5, 145, 115, 10, 146, 116],
  [13, 145, 115, 3, 146, 116],
  [17, 145, 115],
  [17, 145, 115, 1, 146, 116],
  [13, 145, 115, 6, 146, 116],
  [12, 151, 121, 7, 152, 122],
  [6, 151, 121, 14, 152, 122],
  [17, 152, 122, 4, 153, 123],
  [4, 152, 122, 18, 153, 123],
  [20, 147, 117, 4, 148, 118],
  [19, 148, 118, 6, 149, 119]
];

const RS_BLOCKS_M: readonly BlockSpec[] = [
  [1, 26, 16],
  [1, 44, 28],
  [1, 70, 44],
  [2, 50, 32],
  [2, 67, 43],
  [4, 43, 27],
  [4, 49, 31],
  [2, 60, 38, 2, 61, 39],
  [3, 58, 36, 2, 59, 37],
  [4, 69, 43, 1, 70, 44],
  [1, 80, 50, 4, 81, 51],
  [6, 58, 36, 2, 59, 37],
  [8, 59, 37, 1, 60, 38],
  [4, 64, 40, 5, 65, 41],
  [5, 65, 41, 5, 66, 42],
  [7, 73, 45, 3, 74, 46],
  [10, 74, 46, 1, 75, 47],
  [9, 69, 43, 4, 70, 44],
  [3, 70, 44, 11, 71, 45],
  [3, 67, 41, 13, 68, 42],
  [17, 68, 42],
  [17, 74, 46],
  [4, 75, 47, 14, 76, 48],
  [6, 73, 45, 14, 74, 46],
  [8, 75, 47, 13, 76, 48],
  [19, 74, 46, 4, 75, 47],
  [22, 73, 45, 3, 74, 46],
  [3, 73, 45, 23, 74, 46],
  [21, 73, 45, 7, 74, 46],
  [19, 75, 47, 10, 76, 48],
  [2, 74, 46, 29, 75, 47],
  [10, 74, 46, 23, 75, 47],
  [14, 74, 46, 21, 75, 47],
  [14, 74, 46, 23, 75, 47],
  [12, 75, 47, 26, 76, 48],
  [6, 75, 47, 34, 76, 48],
  [29, 74, 46, 14, 75, 47],
  [13, 74, 46, 32, 75, 47],
  [40, 75, 47, 7, 76, 48],
  [18, 75, 47, 31, 76, 48]
];

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255]!;
}

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a]! + GF_LOG[b]!]!;
}

function rsGenerator(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const root = GF_EXP[i]!;
    for (let j = 0; j < poly.length; j++) {
      next[j] = (next[j]! ^ poly[j]!) & 0xff;
      next[j + 1] = (next[j + 1]! ^ gfMul(poly[j]!, root)) & 0xff;
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data: Uint8Array, ecCount: number): Uint8Array {
  const gen = rsGenerator(ecCount);
  const res = new Uint8Array(ecCount);
  for (const byte of data) {
    const factor = byte ^ res[0]!;
    res.copyWithin(0, 1);
    res[ecCount - 1] = 0;
    if (factor !== 0) {
      for (let i = 0; i < ecCount; i++) {
        res[i] = (res[i]! ^ gfMul(gen[i + 1]!, factor)) & 0xff;
      }
    }
  }
  return res;
}

interface BlockDef {
  total: number;
  data: number;
}

function expandBlocks(spec: BlockSpec): BlockDef[] {
  const blocks: BlockDef[] = [];
  for (let i = 0; i < spec[0]; i++) blocks.push({ total: spec[1], data: spec[2] });
  if (spec.length === 6) {
    for (let i = 0; i < spec[3]; i++) blocks.push({ total: spec[4], data: spec[5] });
  }
  return blocks;
}

function pickVersion(byteLength: number, ecc: QrEccLevel): { version: number; blocks: BlockDef[] } {
  const table = ecc === 'L' ? RS_BLOCKS_L : RS_BLOCKS_M;
  for (let version = 1; version <= 40; version++) {
    const blocks = expandBlocks(table[version - 1]!);
    const totalDataBytes = blocks.reduce((sum, b) => sum + b.data, 0);
    const countBits = version < 10 ? 8 : 16;
    const overheadBits = 4 + countBits;
    const availablePayloadBytes = Math.floor((totalDataBytes * 8 - overheadBits) / 8);
    if (byteLength <= availablePayloadBytes) {
      return { version, blocks };
    }
  }
  throw new Error('Payload too large for QR code');
}

function encodeCodewords(bytes: Uint8Array, blocks: BlockDef[], version: number): Uint8Array {
  const totalDataBytes = blocks.reduce((sum, b) => sum + b.data, 0);
  const bits: number[] = [];
  const pushBits = (value: number, width: number) => {
    for (let i = width - 1; i >= 0; i--) bits.push((value >>> i) & 1);
  };

  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, version < 10 ? 8 : 16);
  for (const byte of bytes) pushBits(byte, 8);

  const maxBits = totalDataBytes * 8;
  const terminator = Math.min(4, maxBits - bits.length);
  pushBits(0, terminator);
  while (bits.length % 8 !== 0) bits.push(0);

  const dataBytes = new Uint8Array(totalDataBytes);
  let byteIdx = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let val = 0;
    for (let b = 0; b < 8; b++) val = (val << 1) | bits[i + b]!;
    dataBytes[byteIdx++] = val;
  }
  const padCycle = [0xec, 0x11];
  let padIdx = 0;
  while (byteIdx < totalDataBytes) {
    dataBytes[byteIdx++] = padCycle[padIdx++ % 2]!;
  }

  const dataChunks: Uint8Array[] = [];
  const ecChunks: Uint8Array[] = [];
  let offset = 0;
  for (const block of blocks) {
    const chunk = dataBytes.subarray(offset, offset + block.data);
    offset += block.data;
    dataChunks.push(chunk);
    ecChunks.push(rsRemainder(chunk, block.total - block.data));
  }

  const maxDataLen = Math.max(...dataChunks.map((c) => c.length));
  const maxEcLen = Math.max(...ecChunks.map((c) => c.length));
  const interleaved: number[] = [];

  for (let i = 0; i < maxDataLen; i++) {
    for (const chunk of dataChunks) if (i < chunk.length) interleaved.push(chunk[i]!);
  }
  for (let i = 0; i < maxEcLen; i++) {
    for (const chunk of ecChunks) if (i < chunk.length) interleaved.push(chunk[i]!);
  }

  return new Uint8Array(interleaved);
}

function bchDigit(value: number): number {
  let digits = 0;
  while (value !== 0) {
    digits++;
    value >>>= 1;
  }
  return digits;
}

function formatBits(ecc: QrEccLevel, mask: number): number {
  const eccBits = ecc === 'L' ? 0b01 : 0b00;
  const data = (eccBits << 3) | mask;
  const g15 = 0b10100110111;
  let rem = data << 10;
  while (bchDigit(rem) >= bchDigit(g15)) {
    rem ^= g15 << (bchDigit(rem) - bchDigit(g15));
  }
  return ((data << 10) | rem) ^ 0b101010000010010;
}

function versionBits(version: number): number {
  const g18 = 0b1111100100101;
  let rem = version << 12;
  while (bchDigit(rem) >= bchDigit(g18)) {
    rem ^= g18 << (bchDigit(rem) - bchDigit(g18));
  }
  return (version << 12) | rem;
}

function maskCondition(mask: number, row: number, col: number): boolean {
  switch (mask) {
    case 0: return (row + col) % 2 === 0;
    case 1: return row % 2 === 0;
    case 2: return col % 3 === 0;
    case 3: return (row + col) % 3 === 0;
    case 4: return (Math.floor(row / 2) + Math.floor(col / 3)) % 2 === 0;
    case 5: return ((row * col) % 2) + ((row * col) % 3) === 0;
    case 6: return (((row * col) % 2) + ((row * col) % 3)) % 2 === 0;
    default: return (((row * col) % 3) + ((row + col) % 2)) % 2 === 0;
  }
}

function penaltyScore(modules: Uint8Array, size: number): number {
  const at = (r: number, c: number) => modules[r * size + c]!;
  let penalty = 0;

  // Rule 1: 5+ consecutive same color in row or col.
  for (let r = 0; r < size; r++) {
    let runColor = at(r, 0);
    let runLen = 1;
    for (let c = 1; c < size; c++) {
      if (at(r, c) === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = at(r, c);
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }
  for (let c = 0; c < size; c++) {
    let runColor = at(0, c);
    let runLen = 1;
    for (let r = 1; r < size; r++) {
      if (at(r, c) === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = at(r, c);
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }

  // Rule 2: 2x2 blocks.
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const sum = at(r, c) + at(r, c + 1) + at(r + 1, c) + at(r + 1, c + 1);
      if (sum === 0 || sum === 4) penalty += 3;
    }
  }

  // Rule 3: 1:1:3:1:1 finder-like patterns.
  const matchPattern = (arr: number[], idx: number): boolean =>
    (arr[idx] === 1 &&
      arr[idx + 1] === 0 &&
      arr[idx + 2] === 1 &&
      arr[idx + 3] === 1 &&
      arr[idx + 4] === 1 &&
      arr[idx + 5] === 0 &&
      arr[idx + 6] === 1 &&
      ((idx >= 4 && arr[idx - 1] === 0 && arr[idx - 2] === 0 && arr[idx - 3] === 0 && arr[idx - 4] === 0) ||
        (idx + 10 < arr.length &&
          arr[idx + 7] === 0 &&
          arr[idx + 8] === 0 &&
          arr[idx + 9] === 0 &&
          arr[idx + 10] === 0)));

  for (let r = 0; r < size; r++) {
    const rowArr: number[] = [];
    for (let c = 0; c < size; c++) rowArr.push(at(r, c));
    for (let c = 0; c <= size - 7; c++) if (matchPattern(rowArr, c)) penalty += 40;
  }
  for (let c = 0; c < size; c++) {
    const colArr: number[] = [];
    for (let r = 0; r < size; r++) colArr.push(at(r, c));
    for (let r = 0; r <= size - 7; r++) if (matchPattern(colArr, r)) penalty += 40;
  }

  // Rule 4: dark ratio.
  let dark = 0;
  for (const m of modules) if (m) dark++;
  const percent = (dark * 100) / (size * size);
  const prev5 = Math.floor(percent / 5) * 5;
  const next5 = prev5 + 5;
  penalty += Math.min(Math.abs(prev5 - 50) / 5, Math.abs(next5 - 50) / 5) * 10;

  return penalty;
}

function buildBaseMatrix(version: number): { modules: Int8Array; isFunction: Uint8Array; size: number } {
  const size = version * 4 + 17;
  const modules = new Int8Array(size * size).fill(-1);
  const isFunction = new Uint8Array(size * size);

  const setFn = (r: number, c: number, dark: boolean) => {
    modules[r * size + c] = dark ? 1 : 0;
    isFunction[r * size + c] = 1;
  };

  const drawFinder = (top: number, left: number) => {
    for (let r = -1; r <= 7; r++) {
      for (let c = -1; c <= 7; c++) {
        const rr = top + r;
        const cc = left + c;
        if (rr < 0 || rr >= size || cc < 0 || cc >= size) continue;
        const isDark =
          (r >= 0 && r <= 6 && (c === 0 || c === 6)) ||
          (c >= 0 && c <= 6 && (r === 0 || r === 6)) ||
          (r >= 2 && r <= 4 && c >= 2 && c <= 4);
        setFn(rr, cc, isDark);
      }
    }
  };

  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Alignment patterns (must be placed before timing patterns since centers at row/col 6 overlap timing).
  const coords = ALIGNMENT_POSITIONS[version - 1]!;
  for (const r of coords) {
    for (const c of coords) {
      if (isFunction[r * size + c]) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
          setFn(r + dr, c + dc, dark);
        }
      }
    }
  }

  // Timing patterns.
  for (let i = 8; i < size - 8; i++) {
    if (!isFunction[6 * size + i]) setFn(6, i, i % 2 === 0);
    if (!isFunction[i * size + 6]) setFn(i, 6, i % 2 === 0);
  }

  // Dark module and reserved format areas.
  setFn(size - 8, 8, true);
  for (let i = 0; i < 9; i++) {
    if (!isFunction[8 * size + i]) setFn(8, i, false);
    if (!isFunction[i * size + 8]) setFn(i, 8, false);
  }
  for (let i = 0; i < 8; i++) {
    if (!isFunction[8 * size + (size - 1 - i)]) setFn(8, size - 1 - i, false);
    if (!isFunction[(size - 1 - i) * size + 8]) setFn(size - 1 - i, 8, false);
  }

  // Reserved version info areas (v7..v40).
  if (version >= 7) {
    const bits = versionBits(version);
    for (let i = 0; i < 18; i++) {
      const dark = ((bits >>> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = (i % 3) + size - 11;
      setFn(a, b, dark);
      setFn(b, a, dark);
    }
  }

  return { modules, isFunction, size };
}

function writeFormat(modules: Uint8Array, size: number, ecc: QrEccLevel, mask: number): void {
  const bits = formatBits(ecc, mask);
  for (let i = 0; i < 15; i++) {
    const dark = ((bits >>> i) & 1) === 1 ? 1 : 0;
    if (i < 6) modules[i * size + 8] = dark;
    else if (i < 8) modules[(i + 1) * size + 8] = dark;
    else modules[(size - 15 + i) * size + 8] = dark;

    if (i < 8) modules[8 * size + (size - 1 - i)] = dark;
    else if (i < 9) modules[8 * size + 7] = dark;
    else modules[8 * size + (14 - i)] = dark;
  }
}

export function encodeQrMatrix(text: string, ecc: QrEccLevel = 'M'): QrMatrix {
  const bytes = new TextEncoder().encode(text);
  const { version, blocks } = pickVersion(bytes.length, ecc);
  const codewords = encodeCodewords(bytes, blocks, version);
  const { modules: base, isFunction, size } = buildBaseMatrix(version);

  // Place data bits in zig-zag order.
  let bitIndex = 0;
  const totalBits = codewords.length * 8;
  let dirUp = true;

  for (let rightCol = size - 1; rightCol >= 1; rightCol -= 2) {
    if (rightCol === 6) rightCol = 5;
    for (let step = 0; step < size; step++) {
      const row = dirUp ? size - 1 - step : step;
      for (let colOffset = 0; colOffset < 2; colOffset++) {
        const col = rightCol - colOffset;
        if (isFunction[row * size + col]) continue;
        let dark = 0;
        if (bitIndex < totalBits) {
          const byte = codewords[bitIndex >>> 3]!;
          dark = (byte >>> (7 - (bitIndex & 7))) & 1;
          bitIndex++;
        }
        base[row * size + col] = dark;
      }
    }
    dirUp = !dirUp;
  }

  let bestMask = 0;
  let bestScore = Infinity;
  let bestModules = new Uint8Array(size * size);

  for (let mask = 0; mask < 8; mask++) {
    const candidate = new Uint8Array(size * size);
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        const idx = r * size + c;
        let val = base[idx]! === 1 ? 1 : 0;
        if (!isFunction[idx] && maskCondition(mask, r, c)) {
          val ^= 1;
        }
        candidate[idx] = val;
      }
    }
    writeFormat(candidate, size, ecc, mask);
    const score = penaltyScore(candidate, size);
    if (score < bestScore) {
      bestScore = score;
      bestMask = mask;
      bestModules = candidate;
    }
  }

  void bestMask;
  return { size, version, modules: bestModules };
}

export function renderQrToCanvas(
  canvas: HTMLCanvasElement,
  text: string,
  pixelSize = 240,
  ecc: QrEccLevel = 'M'
): QrMatrix {
  const matrix = encodeQrMatrix(text, ecc);
  const quiet = 4;
  const totalModules = matrix.size + quiet * 2;
  const modulePx = Math.max(2, Math.floor(pixelSize / totalModules));
  const canvasPx = totalModules * modulePx;

  canvas.width = canvasPx;
  canvas.height = canvasPx;
  const ctx = canvas.getContext('2d');
  if (!ctx) throw new Error('Canvas unavailable');

  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, canvasPx, canvasPx);
  ctx.fillStyle = '#0f172a';

  for (let r = 0; r < matrix.size; r++) {
    for (let c = 0; c < matrix.size; c++) {
      if (matrix.modules[r * matrix.size + c]) {
        ctx.fillRect((c + quiet) * modulePx, (r + quiet) * modulePx, modulePx, modulePx);
      }
    }
  }
  return matrix;
}
