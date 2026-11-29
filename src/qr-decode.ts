import jsQRModule from 'jsqr';

const jsQR = jsQRModule as unknown as (
  data: Uint8ClampedArray,
  width: number,
  height: number,
  options?: { inversionAttempts?: 'dontInvert' | 'onlyInvert' | 'attemptBoth' | 'invertFirst' }
) => { data: string } | null;

const MAX_QR_FILE_BYTES = 10_000_000;
const MAX_QR_DIMENSION = 4096;
const MAX_QR_PAYLOAD_LENGTH = 2_000_000;

interface CropRegion {
  sx: number;
  sy: number;
  sw: number;
  sh: number;
}

function otsuThreshold(data: Uint8ClampedArray): number {
  const hist = new Uint32Array(256);
  const pixels = data.length / 4;
  for (let i = 0; i < data.length; i += 4) {
    const lum = Math.round(data[i]! * 0.299 + data[i + 1]! * 0.587 + data[i + 2]! * 0.114);
    hist[lum]!++;
  }
  let sum = 0;
  for (let i = 0; i < 256; i++) sum += i * hist[i]!;
  let sumB = 0;
  let wB = 0;
  let maxVar = 0;
  let threshold = 128;
  for (let t = 0; t < 256; t++) {
    wB += hist[t]!;
    if (wB === 0) continue;
    const wF = pixels - wB;
    if (wF === 0) break;
    sumB += t * hist[t]!;
    const mB = sumB / wB;
    const mF = (sum - sumB) / wF;
    const between = wB * wF * (mB - mF) * (mB - mF);
    if (between > maxVar) {
      maxVar = between;
      threshold = t;
    }
  }
  return threshold;
}

function tryJsQr(
  source: CanvasImageSource,
  crop: CropRegion,
  maxDim: number,
  mode: 'raw' | 'otsu' | 'inverted-otsu'
): string | null {
  const scale = Math.min(1, maxDim / Math.max(crop.sw, crop.sh));
  const width = Math.max(1, Math.floor(crop.sw * scale));
  const height = Math.max(1, Math.floor(crop.sh * scale));
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  if (!ctx) return null;

  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, width, height);
  ctx.imageSmoothingEnabled = scale < 1;
  ctx.drawImage(source, crop.sx, crop.sy, crop.sw, crop.sh, 0, 0, width, height);
  const image = ctx.getImageData(0, 0, width, height);

  if (mode !== 'raw') {
    const data = image.data;
    const threshold = otsuThreshold(data);
    for (let i = 0; i < data.length; i += 4) {
      const lum = data[i]! * 0.299 + data[i + 1]! * 0.587 + data[i + 2]! * 0.114;
      const isWhite = mode === 'otsu' ? lum > threshold : lum <= threshold;
      const v = isWhite ? 255 : 0;
      data[i] = v;
      data[i + 1] = v;
      data[i + 2] = v;
      data[i + 3] = 255;
    }
  }

  const result = jsQR(image.data, width, height, { inversionAttempts: 'attemptBoth' });
  if (result?.data && result.data.length <= MAX_QR_PAYLOAD_LENGTH) return result.data;
  return null;
}

async function loadImageFallback(file: File): Promise<{ source: CanvasImageSource; width: number; height: number; cleanup: () => void }> {
  try {
    const bitmap = await createImageBitmap(file);
    return { source: bitmap, width: bitmap.width, height: bitmap.height, cleanup: () => bitmap.close() };
  } catch {
    const url = URL.createObjectURL(file);
    try {
      const img = new Image();
      img.decoding = 'sync';
      await new Promise<void>((resolve, reject) => {
        img.onload = () => resolve();
        img.onerror = () => reject(new Error('QR_UNREADABLE'));
        img.src = url;
      });
      return {
        source: img,
        width: img.naturalWidth,
        height: img.naturalHeight,
        cleanup: () => URL.revokeObjectURL(url)
      };
    } catch {
      URL.revokeObjectURL(url);
      throw new Error('QR_UNREADABLE');
    }
  }
}

export async function decodeQrImageFile(file: File): Promise<string> {
  if (file.size > MAX_QR_FILE_BYTES) throw new Error('QR_FILE_TOO_LARGE');
  const loaded = await loadImageFallback(file);
  try {
    const w = loaded.width;
    const h = loaded.height;
    if (!w || !h || w > MAX_QR_DIMENSION || h > MAX_QR_DIMENSION) {
      throw new Error('QR_DIM_TOO_LARGE');
    }

    if (typeof BarcodeDetector !== 'undefined') {
      try {
        const codes = await new BarcodeDetector({ formats: ['qr_code'] }).detect(loaded.source as ImageBitmapSource);
        const value = codes[0]?.rawValue;
        if (value && value.length <= MAX_QR_PAYLOAD_LENGTH) return value;
      } catch {
        // Fallback to local jsQR passes below.
      }
    }

    const regions: CropRegion[] = [{ sx: 0, sy: 0, sw: w, sh: h }];

    // Mobile screenshots (iPhone / Android portrait) have full-width QR cards inside tall frames.
    if (h > w * 1.25) {
      const sqY = Math.max(0, Math.floor((h - w) / 2));
      regions.push({ sx: 0, sy: sqY, sw: w, sh: Math.min(h - sqY, w) });
      regions.push({ sx: 0, sy: Math.floor(h * 0.14), sw: w, sh: Math.floor(h * 0.65) });
      regions.push({ sx: 0, sy: Math.floor(h * 0.22), sw: w, sh: Math.floor(h * 0.55) });
    } else if (w > h * 1.25) {
      const sqX = Math.max(0, Math.floor((w - h) / 2));
      regions.push({ sx: sqX, sy: 0, sw: Math.min(w - sqX, h), sh: h });
    }

    // Center crop preserving 88% width (avoid slicing finder corners on full-width mobile QR cards).
    regions.push({
      sx: Math.floor(w * 0.06),
      sy: Math.floor(h * 0.12),
      sw: Math.floor(w * 0.88),
      sh: Math.floor(h * 0.76)
    });

    // Pass 1: native-resolution crops (preserves 1:1 sharp pixels for dense multi-account QRs).
    for (const region of regions) {
      const hit = tryJsQr(loaded.source, region, 2800, 'raw');
      if (hit) return hit;
    }

    // Pass 2: Otsu adaptive binarization (handles dark mode / tinted / low-contrast screenshots).
    for (const region of regions) {
      const hit =
        tryJsQr(loaded.source, region, 2200, 'otsu') ??
        tryJsQr(loaded.source, region, 2200, 'inverted-otsu');
      if (hit) return hit;
    }

    // Pass 3: downsampled pass (helps when phone screenshot pixels have subpixel smoothing).
    for (const region of regions.slice(0, 3)) {
      const hit =
        tryJsQr(loaded.source, region, 1024, 'raw') ??
        tryJsQr(loaded.source, region, 1024, 'otsu');
      if (hit) return hit;
    }

    throw new Error('QR_UNREADABLE');
  } finally {
    loaded.cleanup();
  }
}
