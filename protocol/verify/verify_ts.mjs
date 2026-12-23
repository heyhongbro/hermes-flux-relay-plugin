import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const subtle = globalThis.crypto.subtle;
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectorsPath = path.resolve(__dirname, '../test-vectors/vectors-v0.1.0.json');
const V = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'));

const PROTOCOL_NAME = Buffer.from('Noise_IK_25519_AESGCM_SHA256', 'ascii');
const PROLOGUE_DOMAIN = Buffer.from('hermes-flux-noise-ik-v1\x00', 'ascii');
const PKCE_DOMAIN = Buffer.from('hermes-flux-pkce-v1\x00', 'ascii');
const GW_AUTH_DOMAIN = Buffer.from('hermes-flux-gw-auth-v1\x00', 'ascii');
const V2_SUBKEY_INFO = Buffer.from('hermes-flux-v2-subkey', 'ascii');

const PKCS8_X25519_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');
const SPKI_X25519_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const SPKI_ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function hexToBytes(hex) {
  return Uint8Array.from(Buffer.from(hex, 'hex'));
}

function bytesToHex(bytes) {
  return Buffer.from(bytes).toString('hex');
}

function u16be(n) {
  const b = Buffer.allocUnsafe(2);
  b.writeUInt16BE(n, 0);
  return b;
}

function u64be(n) {
  const b = Buffer.allocUnsafe(8);
  b.writeBigUInt64BE(BigInt(n), 0);
  return b;
}

function encodePrologue({ version, instanceId, clientPubKey, gwPubKey, tunnelKind }) {
  const v = Buffer.from(version, 'utf8');
  const inst = Buffer.from(instanceId, 'utf8');
  const tk = Buffer.from(tunnelKind, 'utf8');
  return Buffer.concat([
    PROLOGUE_DOMAIN,
    u16be(v.length),
    v,
    u16be(inst.length),
    inst,
    u16be(32),
    Buffer.from(clientPubKey),
    u16be(32),
    Buffer.from(gwPubKey),
    u16be(tk.length),
    tk,
  ]);
}

async function sha256(bytes) {
  return new Uint8Array(await subtle.digest('SHA-256', bytes));
}

async function hmacSha256(keyBytes, dataBytes) {
  const key = await subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', key, dataBytes));
}

async function hkdf2(ck, ikm) {
  const tempKey = await hmacSha256(ck, ikm);
  const out1 = await hmacSha256(tempKey, Uint8Array.of(1));
  const out2 = await hmacSha256(tempKey, Buffer.concat([out1, Uint8Array.of(2)]));
  return [out1, out2];
}

function noiseNonce(nBigInt) {
  const buf = new ArrayBuffer(12);
  const view = new DataView(buf);
  view.setUint32(0, 0, false);
  view.setBigUint64(4, BigInt(nBigInt), false);
  return new Uint8Array(buf);
}

async function aesGcmEncrypt(keyBytes, nBigInt, ad, pt) {
  const key = await subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['encrypt']);
  const out = await subtle.encrypt({ name: 'AES-GCM', iv: noiseNonce(nBigInt), additionalData: ad }, key, pt);
  return new Uint8Array(out);
}

async function aesGcmDecrypt(keyBytes, nBigInt, ad, ct) {
  const key = await subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
  const out = await subtle.decrypt({ name: 'AES-GCM', iv: noiseNonce(nBigInt), additionalData: ad }, key, ct);
  return new Uint8Array(out);
}

async function noiseRekey(keyBytes) {
  const rekeyNonce = hexToBytes('00000000ffffffffffffffff');
  const key = await subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['encrypt']);
  const out = await subtle.encrypt({ name: 'AES-GCM', iv: rekeyNonce, additionalData: new Uint8Array(0) }, key, new Uint8Array(32));
  return new Uint8Array(out).slice(0, 32);
}

async function x25519Dh(privRaw, pubRaw) {
  const privKey = await subtle.importKey('pkcs8', Buffer.concat([PKCS8_X25519_PREFIX, privRaw]), { name: 'X25519' }, false, ['deriveBits']);
  const pubKey = await subtle.importKey('spki', Buffer.concat([SPKI_X25519_PREFIX, pubRaw]), { name: 'X25519' }, false, []);
  return new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pubKey }, privKey, 256));
}

function makeFifoQueue() {
  let tail = Promise.resolve();
  return (fn) => {
    const run = tail.then(fn, fn);
    tail = run.then(() => {}, () => {});
    return run;
  };
}

test('L1: canonical prologue matches golden vector', () => {
  const p = V.prologue_canonical;
  const enc = encodePrologue({
    version: p.version,
    instanceId: p.instance_id,
    clientPubKey: hexToBytes(p.client_pub_key_hex),
    gwPubKey: hexToBytes(p.gw_pub_key_hex),
    tunnelKind: p.tunnel_kind,
  });
  assert.equal(bytesToHex(enc), p.encoded_hex);
});

test('L1: Noise_IK WebCrypto handshake, BE64 boundary nonces, REKEY(), and FIFO serialization', async () => {
  const nk = V.noise_ik_full;
  const sIPriv = hexToBytes(nk.s_i_priv_hex);
  const sIPub = hexToBytes(nk.s_i_pub_hex);
  const eIPriv = hexToBytes(nk.e_i_priv_hex);
  const eIPub = hexToBytes(nk.e_i_pub_hex);
  const sRPub = hexToBytes(nk.s_r_pub_hex);
  const prologue = hexToBytes(V.prologue_canonical.encoded_hex);

  let h = new Uint8Array(32);
  h.set(PROTOCOL_NAME);
  let ck = h;
  h = await sha256(Buffer.concat([h, prologue]));
  h = await sha256(Buffer.concat([h, sRPub]));

  // Msg 1 (Initiator)
  h = await sha256(Buffer.concat([h, eIPub]));
  let k;
  [ck, k] = await hkdf2(ck, await x25519Dh(eIPriv, sRPub));
  const encS = await aesGcmEncrypt(k, 0n, h, sIPub);
  h = await sha256(Buffer.concat([h, encS]));
  [ck, k] = await hkdf2(ck, await x25519Dh(sIPriv, sRPub));
  const encP1 = await aesGcmEncrypt(k, 0n, h, new Uint8Array(0));
  h = await sha256(Buffer.concat([h, encP1]));
  const msg1 = Buffer.concat([eIPub, encS, encP1]);
  assert.equal(bytesToHex(msg1), nk.msg1_hex);

  // Msg 2 (Initiator reads Responder)
  const msg2 = hexToBytes(nk.msg2_hex);
  const re = msg2.slice(0, 32);
  const encP2 = msg2.slice(32, 48);
  h = await sha256(Buffer.concat([h, re]));
  [ck, k] = await hkdf2(ck, await x25519Dh(eIPriv, re));
  [ck, k] = await hkdf2(ck, await x25519Dh(sIPriv, re));
  const pt2 = await aesGcmDecrypt(k, 0n, h, encP2);
  assert.equal(pt2.length, 0);
  h = await sha256(Buffer.concat([h, encP2]));
  assert.equal(bytesToHex(h), nk.handshake_hash_hex);

  const [csI2R, csR2I] = await hkdf2(ck, new Uint8Array(0));
  assert.equal(bytesToHex(csI2R), nk.cs_i2r_key_hex);
  assert.equal(bytesToHex(csR2I), nk.cs_r2i_key_hex);

  // Encrypt all transport_i2r vectors via FIFO queue
  const encQueue = makeFifoQueue();
  const encrypted = await Promise.all(
    nk.transport_i2r.map((item) =>
      encQueue(() => aesGcmEncrypt(csI2R, BigInt(item.nonce), new Uint8Array(0), hexToBytes(item.plaintext_hex)))
    )
  );
  encrypted.forEach((ct, idx) => {
    assert.equal(bytesToHex(ct), nk.transport_i2r[idx].ciphertext_hex);
  });

  // REKEY() + post-rekey monotonic nonce
  const rk = nk.rekey_i2r;
  const kRekeyed = await noiseRekey(csI2R);
  assert.equal(bytesToHex(kRekeyed), rk.k_rekeyed_hex);
  const ctAfter = await aesGcmEncrypt(kRekeyed, BigInt(rk.nonce_after_rekey), new Uint8Array(0), hexToBytes(rk.plaintext_hex));
  assert.equal(bytesToHex(ctAfter), rk.ciphertext_hex);

  // Decrypt r2i
  const decR2I = await aesGcmDecrypt(csR2I, BigInt(nk.transport_r2i_0.nonce), new Uint8Array(0), hexToBytes(nk.transport_r2i_0.ciphertext_hex));
  assert.equal(bytesToHex(decR2I), nk.transport_r2i_0.plaintext_hex);
});

test('L1: V2 HKDF epoch subkey derivation matches', async () => {
  const sk = hexToBytes(V.v2_subkey_hkdf.session_key_hex);
  for (const c of V.v2_subkey_hkdf.cases) {
    const salt = new ArrayBuffer(8);
    new DataView(salt).setBigUint64(0, BigInt(c.transport_epoch), false);
    const prk = await hmacSha256(new Uint8Array(salt), sk);
    const subkey = await hmacSha256(prk, Buffer.concat([V2_SUBKEY_INFO, Uint8Array.of(1)]));
    assert.equal(bytesToHex(subkey), c.subkey_hex);
  }
});

function encodeVarint(n) {
  let v = BigInt(n);
  const out = [];
  while (v >= 0x80n) {
    out.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  out.push(Number(v));
  return Buffer.from(out);
}

function encodeProtoFieldVarint(fieldNum, value) {
  const key = encodeVarint((BigInt(fieldNum) << 3n) | 0n);
  return Buffer.concat([key, encodeVarint(value)]);
}

function encodeProtoFieldString(fieldNum, str) {
  const key = encodeVarint((BigInt(fieldNum) << 3n) | 2n);
  const raw = Buffer.from(str, 'utf8');
  return Buffer.concat([key, encodeVarint(raw.length), raw]);
}

test('L1: PingPong & PopEndpoint proto3 wire parity matches Rust prost', () => {
  const pingBytes = Buffer.concat([
    encodeProtoFieldVarint(1, 1),
    encodeProtoFieldVarint(2, 42),
    encodeProtoFieldVarint(3, 1700000000000n),
  ]);
  assert.equal(pingBytes.toString('hex'), '0801102a1880d095ffbc31');

  const epBytes = Buffer.concat([
    encodeProtoFieldString(1, 'pop-cn-1'),
    encodeProtoFieldString(2, 'cn-east'),
    encodeProtoFieldString(3, 'cn1.relay.hermesflux.com'),
    encodeProtoFieldVarint(4, 443),
    encodeProtoFieldString(5, 'pin-cn-1'),
  ]);
  assert.ok(epBytes.includes(Buffer.from('cn-east', 'utf8')));
  assert.ok(epBytes.includes(Buffer.from('pin-cn-1', 'utf8')));
  assert.equal(epBytes.includes(Buffer.from([0x30, 0x01])), false);

  const plainEp = V.pop_endpoint_plaintext_wire;
  assert.ok(plainEp, 'missing pop_endpoint_plaintext_wire golden vector');
  const plainEpBytes = Buffer.concat([
    encodeProtoFieldString(1, plainEp.pop_id),
    encodeProtoFieldString(2, plainEp.region_id),
    encodeProtoFieldString(3, plainEp.wss_host),
    encodeProtoFieldVarint(4, plainEp.port),
    encodeProtoFieldVarint(6, plainEp.allow_plaintext ? 1 : 0),
  ]);
  assert.equal(plainEpBytes.toString('hex'), plainEp.encoded_hex);
  assert.ok(plainEpBytes.subarray(-2).equals(Buffer.from([0x30, 0x01])));

  const cd = V.client_disconnect_wire;
  const cdInner = Buffer.concat([
    encodeProtoFieldVarint(1, cd.close_code),
    encodeProtoFieldString(2, cd.reason),
  ]);
  assert.equal(cdInner.toString('hex'), cd.inner_hex);
  const tag19 = encodeVarint((19n << 3n) | 2n);
  assert.equal(tag19.toString('hex'), '9a01');
  const cdFrame = Buffer.concat([
    encodeProtoFieldVarint(1, 1),
    encodeProtoFieldString(2, cd.client_id),
    tag19,
    encodeVarint(cdInner.length),
    cdInner,
  ]);
  assert.equal(cdFrame.toString('hex'), cd.tunnel_frame_hex);
});

test('L1: SignedEnvelope Ed25519 verify-before-decode & tamper rejection', async () => {
  const se = V.signed_envelope_ed25519;
  const pubKey = await subtle.importKey('spki', Buffer.concat([SPKI_ED25519_PREFIX, hexToBytes(se.ed25519_pub_hex)]), { name: 'Ed25519' }, false, ['verify']);

  for (const entry of [se.pop_manifest, se.control_command]) {
    const dom = hexToBytes(entry.domain_sep_hex);
    const payload = hexToBytes(entry.payload_hex);
    const sig = hexToBytes(entry.signature_hex);
    const ok = await subtle.verify({ name: 'Ed25519' }, pubKey, sig, Buffer.concat([dom, payload]));
    assert.equal(ok, true);

    const tampered = Uint8Array.from(payload);
    tampered[0] ^= 0x01;
    const bad = await subtle.verify({ name: 'Ed25519' }, pubKey, sig, Buffer.concat([dom, tampered]));
    assert.equal(bad, false);
  }
});

test('L1: canonical PKCE challenge & Ed25519 PoP verify', async () => {
  const pk = V.pkce_and_pop;
  const vb = Buffer.from(pk.verifier, 'utf8');
  const gwPub = hexToBytes(pk.gw_pub_key_hex);
  const digest = await sha256(Buffer.concat([PKCE_DOMAIN, u16be(vb.length), vb, u16be(32), gwPub]));
  const challenge = Buffer.from(digest).toString('base64url');
  assert.equal(challenge, pk.code_challenge);

  const idPub = await subtle.importKey('spki', Buffer.concat([SPKI_ED25519_PREFIX, hexToBytes(pk.gw_identity_pub_hex)]), { name: 'Ed25519' }, false, ['verify']);
  const popOk = await subtle.verify({ name: 'Ed25519' }, idPub, hexToBytes(pk.pop_signature_hex), hexToBytes(pk.pop_message_hex));
  assert.equal(popOk, true);
});

test('L1: GatewayAuthPop canonical u64_be timestamp encoding, verify & tamper rejection', async () => {
  const ga = V.gw_auth_pop;
  assert.equal(GW_AUTH_DOMAIN.toString('hex'), ga.domain_sep_hex);
  const buildMsg = (inst, gwPub, tsMs, nonce) => {
    const ib = Buffer.from(inst, 'utf8');
    const nb = Buffer.from(nonce, 'utf8');
    return Buffer.concat([GW_AUTH_DOMAIN, u16be(ib.length), ib, u16be(32), gwPub, u64be(tsMs), u16be(nb.length), nb]);
  };
  const gwPub = hexToBytes(ga.gw_pub_key_hex);
  const msg = buildMsg(ga.instance_id, gwPub, ga.timestamp_ms, ga.nonce);
  assert.equal(msg.toString('hex'), ga.message_hex);
  const idPub = await subtle.importKey('spki', Buffer.concat([SPKI_ED25519_PREFIX, hexToBytes(ga.gw_identity_pub_hex)]), { name: 'Ed25519' }, false, ['verify']);
  const sig = hexToBytes(ga.signature_hex);
  assert.equal(await subtle.verify({ name: 'Ed25519' }, idPub, sig, msg), true);

  const flippedGw = Uint8Array.from(gwPub);
  flippedGw[0] ^= 1;
  for (const bad of [
    buildMsg(ga.instance_id, gwPub, ga.timestamp_ms, `${ga.nonce}x`),
    buildMsg(ga.instance_id, gwPub, ga.timestamp_ms + 1, ga.nonce),
    buildMsg(ga.instance_id, flippedGw, ga.timestamp_ms, ga.nonce),
    buildMsg(`${ga.instance_id}_other`, gwPub, ga.timestamp_ms, ga.nonce),
  ]) {
    assert.equal(await subtle.verify({ name: 'Ed25519' }, idPub, sig, bad), false);
  }
});
