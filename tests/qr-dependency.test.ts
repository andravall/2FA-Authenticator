import assert from 'node:assert/strict';
import test from 'node:test';
import jsQR from 'jsqr';

test('pinned local QR decoder is available without network APIs', () => {
  assert.equal(typeof jsQR, 'function');
});
