export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function base64ToBytes(value: string): Uint8Array {
  if (!value || value.length % 4 !== 0 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new Error('Invalid base64');
  }
  const binary = atob(value);
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  if (bytesToBase64(bytes) !== value) throw new Error('Non-canonical base64');
  return bytes;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(value: string): Uint8Array {
  // Google Authenticator mobile sometimes emits URL-encoded standard Base64 (+, /, =) instead of Base64URL (-, _).
  const normalized = value.trim().replace(/\s+/g, '+');
  if (!normalized || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(normalized) || normalized.length % 4 === 1) {
    throw new Error('Invalid base64url');
  }
  const unpadded = normalized.replace(/=+$/, '');
  if (unpadded.length % 4 === 1) throw new Error('Invalid base64url');
  const b64 = unpadded.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (unpadded.length % 4)) % 4);
  const binary = atob(b64);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function normalizeBase32Input(input: string): string {
  return input.replace(/[\s-]/g, '').toUpperCase();
}

export function base32ToBytes(input: string): Uint8Array {
  const clean = normalizeBase32Input(input);
  if (!clean || !/^[A-Z2-7]+=*$/.test(clean)) throw new Error('Invalid Base32 secret');
  const unpadded = clean.replace(/=+$/, '');
  const padding = clean.length - unpadded.length;
  if (padding && (clean.length % 8 !== 0 || padding > 6)) throw new Error('Invalid Base32 padding');
  if (unpadded.length % 8 === 1 || unpadded.length % 8 === 3 || unpadded.length % 8 === 6) {
    throw new Error('Invalid Base32 length');
  }
  let buffer = 0;
  let bits = 0;
  const output: number[] = [];
  for (const char of unpadded) {
    buffer = (buffer << 5) | BASE32_ALPHABET.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      output.push((buffer >>> bits) & 0xff);
    }
  }
  if (bits > 0 && (buffer & ((1 << bits) - 1)) !== 0) throw new Error('Non-canonical Base32');
  if (!output.length) throw new Error('Empty Base32 secret');
  return new Uint8Array(output);
}

export function bytesToBase32(bytes: Uint8Array): string {
  let buffer = 0;
  let bits = 0;
  let out = '';
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32_ALPHABET[(buffer >>> bits) & 31];
    }
  }
  if (bits) out += BASE32_ALPHABET[(buffer << (5 - bits)) & 31];
  return out;
}
