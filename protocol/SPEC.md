# Hermes Flux Relay Protocol Specification (`v0.1.0`)

> Normative public wire, cryptography, and trust specification for **Hermes Flux Relay**.
> Applies across `hermes-flux-relay-plugin` (`sidecar`, `plugin-py`) and client tunnel implementations.

---

## 1. Cipher Suite & Framing Limits

- **Single Cipher Suite**: `Noise_IK_25519_AESGCM_SHA256` (Noise Protocol Framework Rev 34). No cipher negotiation or downgrade mode is permitted.
  - Protocol Name (ASCII, 28 bytes): `"Noise_IK_25519_AESGCM_SHA256"`, zero-padded to 32 bytes for initial `h` / `ck` when initializing `SymmetricState`.
- **Noise Message Caps**:
  - Max Noise message size (including 16-byte AEAD tag): **`65,535 B`** (`MAX_NOISE_MESSAGE_LEN`).
  - Max Noise plaintext size: **`65,519 B`** (`MAX_NOISE_PLAINTEXT_LEN`).
  - Default transport plaintext chunk: **`16,384 B`** (`DEFAULT_CHUNK_LEN`).
  - Throttled transport plaintext chunk: **`<= 4,096 B`** (`THROTTLED_CHUNK_LEN`, activated when `effective_bps <= small_chunk_threshold_bps`, default `512,000` bps), paired with bulk `HTTP_REQ` Yamux window `8,192..16,384 B` and strict priority `WS_TUNNEL > HTTP_REQ`.
- **AES-256-GCM Nonce**:
  - 12 bytes = `0x00000000 || BE64(n)`, starting at `n = 0`, strictly monotonic per direction.
  - Reject and close session if `n == 2^64 - 1` (`0xFFFFFFFFFFFFFFFF`, reserved for `REKEY`).
  - JS/TS implementations MUST use `BigInt` (`DataView.setBigUint64(4, n, false)`) and enforce strict single-writer `encrypt` / single-reader `decrypt` FIFO Promise queues.
- **Deterministic `CipherState::Rekey()`**:
  - Per Noise Rev 34 §4.2:
    `REKEY(k) = AES-256-GCM-ENCRYPT(k, nonce = 0x00000000 || 0xFFFFFFFFFFFFFFFF, ad = empty, pt = 32 zero bytes)[0..32]`
  - **CRITICAL**: The nonce counter `n` is **NOT** reset after `REKEY()` (Noise Rev 34 §5.1).
  - Triggered deterministically per direction after **`2^20` (`1,048,576`) frames** OR **`1 GiB` (`1,073,741,824 B`)** of plaintext since the last rekey.
  - Max session lifetime: **`24h`**, after which a clean 1-RTT re-handshake is initiated.
- **V2 Reserved Subkey Derivation**:
  - `HKDF-SHA256(ikm = session_key, salt = BE64(transport_epoch), info = b"hermes-flux-v2-subkey")[0..32]`.

---

## 2. 1-RTT Handshake, Key Separation & Canonical `prologue`

- **1-RTT Strictness**:
  - Noise Msg 1 payload MUST be **0 bytes** (zero business RPC data).
  - Noise Msg 2 payload MUST be **0 bytes** in V1.
- **Key Separation**:
  - Identity signing keys (**Ed25519**) and Noise static keys (**X25519**) MUST be generated independently; never reuse a Curve25519 scalar across Ed25519 and X25519.
- **Canonical Length-Prefixed `prologue`**:
  ```text
  prologue = b"hermes-flux-noise-ik-v1\x00"
          || u16_be(len(ver))          || utf8(ver)          // e.g. "1"
          || u16_be(len(instance_id))  || utf8(instance_id)
          || u16_be(32)                || client_pub_key     // 32B X25519
          || u16_be(32)                || gw_pub_key         // 32B X25519
          || u16_be(len(tunnel_kind))  || utf8(tunnel_kind)  // "client_admin" in V1
  ```
  - `tunnel_kind` is `"client_admin"` in V1 (`"peer_roomlink"` reserved).
  - Outer `ConnectReq` carries `client_pub_key`, `instance_id`, and `tunnel_kind`.
  - Responder MUST assert after Msg 1:
    `noise.remote_static() == ConnectReq.client_pub_key == prologue.client_pub_key`
    and verify `client_pub_key` is in the local `0600` authorized allowlist.
  - Responder `CookieJar` MUST be keyed strictly by verified `noise.remote_static()`.

---

## 3. TUF 2-Tier PKI & `SignedEnvelope`

All signed control objects are wrapped in `SignedEnvelope { key_id, payload_bytes, signature }`:
1. **Verify-Before-Decode**: Verify Ed25519 signature over `domain_sep || payload_bytes` **before** Protobuf decoding `payload_bytes`.
2. **Domain Separators** (NUL-terminated ASCII):
   - `PopManifest`: `"hermes-flux-pop-manifest-v1\x00"` (signed by **Offline Root Ed25519**)
   - `PopLiveCatalog`: `"hermes-flux-pop-live-v1\x00"` (signed by delegated online `cmd_signing_key`)
   - `ControlCommand`: `"hermes-flux-cmd-v1\x00"` (signed by delegated online `cmd_signing_key`)
   - `PkcePop`: `"hermes-flux-pkce-pop-v1\x00"` (signed by Gateway Ed25519 identity key over `u16_be(len(instance_id)) || instance_id || u16_be(32) || gw_pub_key || u16_be(len(challenge)) || challenge`)
   - `GatewayAuthPop`: `"hermes-flux-gw-auth-v1\x00"` (signed by Gateway Ed25519 identity key over `u16_be(len(instance_id)) || instance_id || u16_be(32) || gw_pub_key || u64_be(timestamp_ms) || u16_be(len(nonce)) || nonce`)
3. **Anti-Rollback Persistence**: Sidecar atomically persists (`0600` temp + fsync + rename) `manifest_version` and `last_applied_cmd_epoch`, rejecting stale/replayed versions or epochs and any target POP absent from `PopManifest`.

---

## 4. Canonical PKCE Binding

```text
code_challenge = base64url_nopad(
  SHA256(
    b"hermes-flux-pkce-v1\x00"
    || u16_be(len(verifier)) || utf8(verifier)
    || u16_be(32)            || gw_pub_key
  )
)
```

---

## 5. Outer WSS Framing, Close Codes & Inner Typed Yamux Substreams

- **WSS Authentication**: Binary first frame `AUTH_HELLO { bytes pop_ticket }` within 3s (`<= 4,096 B`). `pop_ticket` is opaque `bytes` in the public protocol.
- **Exempt Control Lane**: `AUTH_HELLO`, `AUTH_ACK`, `PING_PONG`, `SESSION_CREDIT`, `QUOTA_STATE`, `CMD_ENVELOPE`.
- **Per-Client Outer Credit**: `SESSION_CREDIT` provides byte-based flow control per `client_id` so one slow client never stalls a shared Gateway WSS `read()`.
- **POP -> Gateway FIFO Disconnect Signal (`CLIENT_DISCONNECT`, tag `19`)**: When a client's outer WSS carrier closes (cleanly or abruptly), the relay POP drains all already-read uplink frames for that `client_id` and enqueues a terminal `CLIENT_DISCONNECT { close_code, reason }` on the per-client FIFO data lane (exempt from queue-depth/byte caps and bandwidth token buckets). Upon receipt, Sidecar immediately tears down the Noise/Yamux session and closes all local loopback HTTP/WebSocket substreams for `client_id`. Relay POPs MUST drop any `CLIENT_DISCONNECT` sent by a client role. Older N-1 Sidecars safely ignore unknown tag `19` (`body = None`).
- **`ConnectAck.error_code` Authorization Semantics**:
  - `DEVICE_REVOKED`: Client public key is present in the Gateway Sidecar's revoked set (either locally cached or after on-demand Control Plane sync). Terminal client auth error.
  - `DEVICE_SYNC_FAILED`: Client public key is not locally authorized and on-demand Control Plane device sync failed (network error, HTTP error, timeout, or malformed response). Transient — clients should retry with backoff rather than rotating or blaming local device keys.
  - `UNAUTHORIZED_CLIENT`: On-demand Control Plane device sync succeeded (or no Control Plane is configured) and the client public key is neither authorized nor revoked.
- **WebSocket Close Codes**:
  - `4001 AUTH_FAILED`
  - `4003 DEVICE_REVOKED`
  - `4009 SESSION_DISPLACED` (duplicate `(account, device, instance)` kick; client disables auto-reconnect without wiping `gw_pub_key` or local credentials)
  - `4010 CREDIT_VIOLATION`
- **Inner Typed Yamux Substreams**:
  - Framed as `u32_be(len) || SubstreamFrame` (proto3) inside Noise-encrypted Yamux streams (`WS_TUNNEL` strict priority over `HTTP_REQ`):
    - `HTTP_REQ`: `HttpReqHead` + `HttpBodyChunk*` ↔ `HttpResHead` + `HttpBodyChunk*`
    - `WS_TUNNEL`: `WsOpen` ↔ `WsOpenAck` + `WsFrame*` / `WsClose`
