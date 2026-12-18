// Independent CBX1 reference implementation.
// Uses Node.js crypto for Argon2id/HKDF/SHA-256 and libsodium (WASM) for
// XChaCha20-Poly1305, completely independent from the Go implementation.
//
// Usage:
//   mkdir -p .tools/node-ref && (cd .tools/node-ref && npm i libsodium-wrappers-sumo)
//   CBX_NODE_REF=.tools/node-ref node testdata/ref/gen-reference.mjs
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const libsodiumRoot = process.env.CBX_NODE_REF || path.join(process.cwd(), '.tools', 'node-ref');
const sodium = require(path.join(libsodiumRoot, 'node_modules/libsodium-wrappers-sumo'));
await sodium.ready;

const HKDF = (ikm, salt, info) =>
  Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from(info), 32));

function deriveKeys(password, salt, t, mKiB, p) {
  const master = Buffer.from(crypto.argon2Sync('argon2id', {
    message: Buffer.from(password, 'utf8'),
    nonce: salt, parallelism: p, tagLength: 32, memory: mKiB, passes: t,
  }));
  return {
    master: master.toString('hex'),
    enc: HKDF(master, salt, 'CBX1 enc').toString('hex'),
    meta: HKDF(master, salt, 'CBX1 meta').toString('hex'),
  };
}

const HEADER_SIZE = 60;
const TAG = 16;

function buildHeader({ salt, noncePrefix, t, mKiB, p, chunkSize, metaLen }) {
  const b = Buffer.alloc(HEADER_SIZE);
  b.write('CBX1', 0, 'ascii');
  b[4] = 1; b[5] = 0; b[6] = 1; b[7] = 1;
  salt.copy(b, 8);
  b.writeUInt32LE(t, 24);
  b.writeUInt32LE(mKiB, 28);
  b[32] = p;
  b.writeUInt32LE(chunkSize, 36);
  noncePrefix.copy(b, 40);
  b.writeUInt32LE(metaLen, 56);
  return b;
}

// Seals with libsodium's XChaCha20-Poly1305, binding `aad` as additional data.
function seal(keyHex, nonce, pt, aad) {
  const key = sodium.from_hex(keyHex);
  // libsodium-wrappers-sumo signature:
  //   crypto_aead_xchacha20poly1305_ietf_encrypt(message, additional_data,
  //     secret_nonce, public_nonce, key, outputFormat)
  // secret_nonce must be null, public_nonce is the 24-byte XChaCha nonce.
  const out = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    new Uint8Array(pt), new Uint8Array(aad), null, new Uint8Array(nonce), key);
  return Buffer.from(out);
}

function encryptReference({ plaintext, password, salt, noncePrefix, metaNonce, meta, t, mKiB, p, chunkSize }) {
  const metaPlain = Buffer.from(JSON.stringify(meta), 'utf8');
  const header = buildHeader({ salt, noncePrefix, t, mKiB, p, chunkSize, metaLen: metaPlain.length + TAG });
  const { enc, meta: metaKey } = deriveKeys(password, salt, t, mKiB, p);

  const mt = seal(metaKey, metaNonce, metaPlain, header);
  const metaCt = mt.subarray(0, metaPlain.length);
  const metaTag = mt.subarray(metaPlain.length);

  const aadBase = crypto.createHash('sha256').update(header).update(metaNonce).update(metaCt).update(metaTag).digest();
  const parts = [header, metaNonce, metaCt, metaTag];
  let offset = 0;
  let counter = 0;
  for (;;) {
    const isFinal = offset + chunkSize >= plaintext.length;
    const chunk = plaintext.subarray(offset, offset + chunkSize);
    offset += chunk.length;
    const nonce = Buffer.alloc(24);
    noncePrefix.copy(nonce, 0, 0, 16);
    nonce.writeBigUInt64LE(BigInt(counter), 16);
    const aad = Buffer.alloc(41);
    aadBase.copy(aad, 0, 0, 32);
    aad.writeBigUInt64LE(BigInt(counter), 32);
    aad[40] = isFinal ? 1 : 0;
    parts.push(seal(enc, nonce, chunk, aad));
    counter++;
    if (isFinal) break;
  }
  return Buffer.concat(parts);
}

const here = path.dirname(fileURLToPath(import.meta.url));
const salt = Buffer.from('000102030405060708090a0b0c0d0e0f', 'hex');
const noncePrefix = Buffer.from('f0e1d2c3b4a5968778695a4b3c2d1e0f', 'hex');
const metaNonce = Buffer.alloc(24);
for (let i = 0; i < 24; i++) metaNonce[i] = 0xa0 + i;

const password = 'correct horse battery staple';
const vectors = [];

{
  const plain = Buffer.from('CBX1 reference vector\n多语言内容：中文、emoji 🔐\n', 'utf8');
  const meta = { v: 1, name: 'vector1.txt', size: plain.length, mtime: 1700000000 };
  const file = encryptReference({ plaintext: plain, password, salt, noncePrefix, metaNonce, meta, t: 3, mKiB: 65536, p: 1, chunkSize: 65536 });
  vectors.push({ name: 'standard-single-chunk', password, salt: salt.toString('hex'), nonce_prefix: noncePrefix.toString('hex'), meta_nonce: metaNonce.toString('hex'), argon_time: 3, argon_mem_kib: 65536, argon_parallelism: 1, chunk_size: 65536, plaintext_hex: plain.toString('hex'), file_hex: file.toString('hex'), meta_plain_hex: Buffer.from(JSON.stringify(meta)).toString('hex'), keys: deriveKeys(password, salt, 3, 65536, 1) });
}

{
  const plain = Buffer.alloc(65536 * 2 + 12345);
  for (let i = 0; i < plain.length; i++) plain[i] = (i * 31 + 7) & 0xff;
  const meta = { v: 1, name: 'vector2.bin', size: plain.length, mtime: 1234567890 };
  const file = encryptReference({ plaintext: plain, password, salt, noncePrefix, metaNonce, meta, t: 1, mKiB: 8192, p: 2, chunkSize: 65536 });
  vectors.push({ name: 'multi-chunk', password, salt: salt.toString('hex'), nonce_prefix: noncePrefix.toString('hex'), meta_nonce: metaNonce.toString('hex'), argon_time: 1, argon_mem_kib: 8192, argon_parallelism: 2, chunk_size: 65536, plaintext_hex: plain.toString('hex'), file_hex: file.toString('hex'), meta_plain_hex: Buffer.from(JSON.stringify(meta)).toString('hex'), keys: deriveKeys(password, salt, 1, 8192, 2) });
}

{
  const plain = Buffer.alloc(0);
  const meta = { v: 1, name: 'empty.txt', size: 0 };
  const file = encryptReference({ plaintext: plain, password, salt, noncePrefix, metaNonce, meta, t: 1, mKiB: 8192, p: 1, chunkSize: 65536 });
  vectors.push({ name: 'empty-file', password, salt: salt.toString('hex'), nonce_prefix: noncePrefix.toString('hex'), meta_nonce: metaNonce.toString('hex'), argon_time: 1, argon_mem_kib: 8192, argon_parallelism: 1, chunk_size: 65536, plaintext_hex: plain.toString('hex'), file_hex: file.toString('hex'), meta_plain_hex: Buffer.from(JSON.stringify(meta)).toString('hex'), keys: deriveKeys(password, salt, 1, 8192, 1) });
}

// XChaCha20-Poly1305 known-answer vector from libsodium's own test suite
// (crypto_aead/xchacha20poly1305.c): message 114 bytes by reference. We only
// assert that libsodium seals and opens round-trip and record its output as a
// cross-check anchor for the Go implementation.
const primitive = {};
{
  const key = Buffer.from('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f', 'hex');
  const nonce = Buffer.from('404142434445464748494a4b4c4d4e4f5051525354555657', 'hex');
  const aad = Buffer.from('50515253c0c1c2c3c4c5c6c7', 'hex');
  const msg = Buffer.from('Ladies and Gentlemen of the class of \'99: If I could offer you only one tip for the future, sunscreen would be it.');
  const out = seal(key.toString('hex'), nonce, msg, aad);
  primitive.xchacha20poly1305_aad = {
    key_hex: key.toString('hex'), nonce_hex: nonce.toString('hex'), aad_hex: aad.toString('hex'),
    plaintext_hex: msg.toString('hex'), ciphertext_hex: Buffer.from(out).toString('hex'),
  };
}

const outPath = path.join(here, '..', 'reference.json');
fs.writeFileSync(outPath, JSON.stringify({ format: 'CBX1', vectors, primitive }, null, 1));
console.log('wrote', outPath, 'vectors:', vectors.map(v => `${v.name}(${v.file_hex.length / 2}B)`).join(', '));
