# Rill/4 wire protocol

[简体中文](../zh-CN/protocol.md) · **English**

This specification covers **authentication version 4** in the current Go implementation of Rill/4. It includes standard QUIC with the optional Fast1RTT handoff and TLS over TCP. Legacy covers, subscription formats and congestion-control algorithms are outside its scope. The [formal model](../../formal/README.md) documents its assumptions and the scope of verification separately.

The wire constants `RL3Q`, `RL3T`, `RL3A` and `EXPORTER-rill-v3-auth` retain their historical spelling. Authentication does not negotiate support for earlier coded repair frames. Upgrade both peers together. Rill/4 uses selective retransmission without FEC. Racing is a local sender policy with no negotiation bit. See the [UDP-only setup](getting-started.md) to disable it in both directions.

## 1. Transport and authentication

Each lane opens its own TLS 1.3 connection with **session resumption prohibited** (standard modes set `SessionTicketsDisabled: true` on the server; bare-IP REALITY may emit decoy post-handshake `NewSessionTicket` records when the donor does, paired with an `UnwrapSession` callback returning `(nil, nil)` so PSK resumption is strictly impossible; `quic` compatibility clients disable tickets, while `reality`/`masque` clients use a zero-storage `noOpMetaSessionCache` so ClientHello retains browser-standard `psk_key_exchange_modes` without ever caching or resuming tickets, and both sides explicitly reject `DidResume`). `reality`/`masque` clients advertise browser-aligned cipher suites, key groups (`X25519MLKEM768`, `X25519`, `P-256`, `P-384`), and TCP ALPN (`h2`, `http/1.1`), strictly enforcing TLS 1.3 and `h2`/`h3` post-handshake. During every bare-IP handshake, the client checks the leaf certificate's Ed25519 public key against its configured server key. The server does not request a TLS client certificate; the client authenticates in the first application message.

| Transport | ALPN | Where to send the request and read the response |
| --- | --- | --- |
| [Dual-Stack REALITY](../../internal/rill/reality_knock.go) (`-cover reality`, default) | `h3` / `h2` | Pre-handshake gate keyed by each peer's Static-Static X25519 DH `ObfsKey` (`HMAC-SHA256(ObfsKey, "rill4-reality-knock-key-v2:")`, never public `serverPub`), cryptographically binding the knock to the exact `X25519MLKEM768` encapsulation key digest (`ekHash`) and `SNI` inside `ClientHello` while pre-validating TLS 1.3 cipher suites, `ALPN` (`h3`/`h2`), and `signature_algorithms` (`0x0807` Ed25519). Defaults to a dual-stack HTTP/3 + PQ donor (`www.cloudflare.com:443`); on startup the server profiles the donor over TCP and UDP/QUIC to mirror its QUIC `ServerDCID` length (4–20B, fallback 8B), certificate chain length, `NewSessionTicket` emission, and `VPS↔Donor` handshake RTT. QUIC locks strictly to QUIC v1 (blocking QUIC v2 and non-v1-Handshake Long Headers), uses standard 8-byte client CIDs, and embeds `salt12 \|\| preTag8 \|\| fullTag12` in `ClientHello.Random` (enforcing `≥1200B` and 0ms `preTag` verification before per-IP-capped `750ms` reassembly buffering so unauthenticated probes flush in 0ms, binding retransmission grace strictly to `(from, DCID, ekHash)`); TCP embeds `salt16 \|\| HMAC16` in `ClientHello.SessionID` binding `ClientRandom \|\| ekHash \|\| SNI`. Unauthorized, replayed, or mutated probes are L4-forwarded directly to the donor site; authorized lanes proceed to HTTP/3 MASQUE / HTTP/2 HTTPT + Fast1RTT. |
| [HTTP/3 MASQUE / HTTP/2 HTTPT](../../internal/rill/masque.go) (`-cover masque`) | `h3` / `h2` | RFC 9298 `Extended CONNECT` (`:protocol=connect-udp`) or full-duplex HTTP/2 `POST` to a per-tenant secret path derived via `HMAC-SHA256(ObfsKey, "rill4-masque-path-v2:")` (or `-masque-path`). Carries `Bearer <base64url(authReq92 \|\| optionalFastMeta)>` and receives `200 OK` + `X-Capsule-Token` (`resp20 \|\| serverSig64` pinned to the server Ed25519 key). Unauthenticated requests fall back to the real website. |
| [UPGen](../../internal/rill/upgen.go) (`-cover upgen`) | None (custom) | Per-peer PSF derived via HKDF from `ObfsKey` (full `MultiIdentity` tenant isolation), 2-RTT hybrid `X25519 + ML-KEM-768` handshake wrapped in `Ex1`–`Ex4` structural envelopes with variable-length padded PQ frames (silent drop on UDP; uniform 4.5–7.5s silent drain on all unauthenticated TCP handshake errors to eliminate NDSS '20 timing oracles), PSF-prefixed randomly padded UDP PQ packets (`<1280B`, zero amplification), AES-128 tag-based header protection across all 13 UDP data-header bytes, 18-byte AEAD-authenticated TCP length chunks, and dynamic UPGen-TCP rail attachment onto active UPGen-UDP sessions. |
| [QUIC / TCP compat](../../internal/rill/std_quic.go) (`-cover quic`) | `h3` / `h2` | Legacy raw-stream mode: QUIC bidirectional stream 0 (`RL3Q`) and start of the decrypted TLS byte stream (`RL3T`) for rolling migrations. |

In `-cover masque` mode, the outer handshake uses a real CA / ACME X.509 certificate chain, while `serverSig64` in `X-Capsule-Token` is signed with the server's static Ed25519 key to bind the current TLS exporter and client signature prefix against rogue-CA MITM:

```text
serverSig = Ed25519.Sign(serverPrivateKey, ekm || "RILL4-MASQUE-RESP" || resp20[0:20] || clientSig[0:16])
```

All Rill integers are unsigned and big-endian. Offsets start at zero, ranges exclude the upper bound and magic values are literal ASCII. Neither authentication message has a length prefix.

### Client request · 92 bytes

| Bytes | Field | Encoding |
| --- | --- | --- |
| `[0,4)` | Magic | `RL3Q` for QUIC, `RL3T` for TCP |
| `[4,5)` | Version | `0x04` |
| `[5,6)` | Flags | `0x01` PathJoin, `0x02` Fast1RTT (QUIC only). Combine with bitwise OR. |
| `[6,7)` | Lanes | Requested lane count |
| `[7,8)` | Reserved | Sender writes zero |
| `[8,16)` | SessionID | Zero on creation, existing ID on join |
| `[16,20)` | LaneID | One on creation, requested ID on join |
| `[20,28)` | JoinSeq | One on creation, session-wide counter on join |
| `[28,92)` | Signature | 64-byte Ed25519 signature |

`buildStdAuthReq` and `verifyStdAuthReq` in [std_quic.go](../../internal/rill/std_quic.go) use the current connection's TLS exporter. The context is the configured PSK string converted directly to bytes. `||` denotes concatenation.

```text
ekm = ExportKeyingMaterial("EXPORTER-rill-v3-auth", bytes(PSK), 32)
signature = Ed25519.Sign(clientPrivateKey, ekm || request[0:28])
```

After checking the fixed length, transport magic and version, the server tries each registered peer's PSK context and Ed25519 public key until a signature verifies. The signed input is exactly 60 bytes, including the reserved byte. Send unused flag bits as zero. Neither the reserved byte nor unknown flag bits are validated separately.

### Optional QUIC metadata · 40–74 bytes

If the request sets Fast1RTT, append the following bytes immediately after the signature on the same stream or `Proxy-Authorization` payload. QUIC protects this extension. The signed prefix includes the flag and ends before the extension. Three encodings are supported:

1. **Compact 40B (4B + 4B)**: `ClientRandom[32] || ClientDCID[4] || ServerDCID[4]`
2. **Variable ClientDCID (`meta[32] & 0x80 == 0`)**: `ClientRandom[32] || cLen(1B, 4..20) || ClientDCID[cLen] || ServerDCID[4]`
3. **Variable ClientDCID + ServerDCID (`meta[32] & 0x80 != 0`, used by REALITY donor-mirrored 4–20B ServerDCIDs)**: `ClientRandom[32] || (0x80|cLen)(1B) || ClientDCID[cLen] || sLen(1B, 4..20) || ServerDCID[sLen]`

| Field | Use |
| --- | --- |
| TLS ClientRandom (32B) | Matched against this connection's isolated `KeyLogWriter` entry to obtain its directional application traffic secrets |
| ClientDCID (4–20B) | Destination CID for server → client (must match a CID observed by this connection's QUIC tracer) |
| ServerDCID (4–20B) | Destination CID for client → server (must match a CID observed by this connection's QUIC tracer) |

### Server response · 20 bytes

| Bytes | Field | Encoding |
| --- | --- | --- |
| `[0,4)` | Magic | `RL3A` on both transports |
| `[4,5)` | Status | Zero for success. The client rejects any other value. |
| `[5,6)` | Flags | Request flags with Fast1RTT cleared on QUIC fallback. TCP echoes the flags. |
| `[6,8)` | Reserved | Sender writes zeros |
| `[8,16)` | SessionID | Assigned or joined session |
| `[16,20)` | LaneID | Assigned lane |

The response is protected by the transport and carries no separate signature. The client checks the length, magic and status. When joining a session, the client also requires the returned SessionID to match and uses the returned LaneID.

Do not wait for a structured failure response. QUIC closes on failed authentication. On a TCP magic or signature mismatch, the decrypted bytes may be passed to a configured fallback service. Otherwise the connection closes.

## 2. Session and lane lifecycle

1. **Create.** The server takes the join branch only when PathJoin is set **and** SessionID is nonzero. Otherwise it assigns a random nonzero SessionID and lane 1 and stores a copy of the verified client's Ed25519 public key as the owner. Creation fails if the ID is in use. A requested count of 1–16 overrides the server's lane setting. Creation does not consume JoinSeq.
2. **Join.** Authenticate a new connection with the existing SessionID and PathJoin. The Go client allocates increasing LaneIDs. Zero requests server allocation. QUIC and TCP share a JoinSeq counter starting at 1. After lookup, the server takes the session lock and checks that the table still refers to this instance, the server and session are open, and the verified public key matches the owner. Configurations sharing a key represent one principal. A new client key requires a new session.
3. **Consume JoinSeq.** In the same critical section, [ReplayFilter](../../internal/rill/crypto.go) rejects zero, previously accepted values and values at least 16,384 behind the highest accepted sequence. New values within the window may arrive out of order. The ring uses 257 64-bit words so that both partial boundary words fit. A failed admission closes the new connection without consuming the sequence. A successful admission consumes it even if installation or the response later fails. If the session closes concurrently between admission and lane installation, `AddPlainRail`/`AddStdQUICLane`/`AddFastQUICLane` reject attachment and roll back any fast-path table entry; if writing the response fails after installation, `removeUnconfirmedLane` tears down the unconfirmed lane.
4. **Activate.** TCP and ordinary QUIC lanes start active. For Fast1RTT, the client starts active and queues a Rill Ping. The server changes from joining to active on the first nonempty fast datagram that passes the lane packet-number filter. It removes unconfirmed joining lanes after 10 seconds.
5. **Retire or close.** During rotation, the client joins a replacement before sending LaneRetire for the old lane. Once a lane starts draining, it is no longer scheduled. Its outstanding reliable items can move to other lanes. After the last transport closes, the server and standalone TCP client close the session. A QUIC client can first try a replacement. The server removes the session from its table on cancellation.

See `admitStdSession`, `spawnSession` and `acceptStdJoin` in [server.go](../../internal/rill/server.go) and `joinNewLane`, `processPlainDatagram` and `onRailClosed` in [session.go](../../internal/rill/session.go).

## 3. Data packets and Fast1RTT

Rill packet numbers (PNs) start at 1 per lane and direction. Each lane has its own receive bitmap, separate from JoinSeq. Ordinary transports reconstruct a 64-bit PN from its low 32 bits relative to the next expected PN.

| Path | Payload after transport decryption |
| --- | --- |
| Ordinary QUIC | One QUIC DATAGRAM carries `PN_low32 \|\| frames`. |
| TLS over TCP | Repeat `length_u16 \|\| PN_low32 \|\| frames`. Length counts everything after itself, independent of TLS record boundaries. The reader accepts 4–1500 bytes and ignores a packet containing only the PN. |
| Fast1RTT | Optional QUIC ACK followed by `0x30 \|\| frames`. This DATAGRAM occupies the remaining QUIC payload. Derive the Rill PN as `QUIC_PN - 4096`. There is no inner PN field. |

The non-Cubic client offers Fast1RTT only when this connection has both directional TLS application traffic secrets, its QUIC tracer observed the negotiated CIDs (4–20 bytes), bootstrap 1-RTT send/receive packet numbers remain strictly below `3840` (`4096 - 256`), and no `KeyPhase` key update has occurred. The server independently verifies those per-connection metadata and PN bounds and accepts only if `TryRegisterFastKey` claims the `ServerDCID` (4–20 bytes) without overwriting an active entry. Otherwise it clears the bit and keeps the ordinary QUIC DATAGRAM transport. The client switches only after requesting the feature, receiving the bit in a successful response and initializing its local packet protection. TCP never switches.

[Fast1RTT](../../internal/rill/std_quic_fast1rtt.go) uses this connection's directional TLS application traffic secrets and negotiated cipher suite for QUIC packet and header protection, including RFC 9001 §6 `KeyPhase` key updates (`"quic ku"` HKDF chaining every 64–192 MiB while keeping the header protection key fixed). The sender uses a short header (`0x43` / `0x47` depending on KeyPhase before protection), a negotiated-length destination CID (4–20 bytes), a four-byte truncated QUIC PN and a 16-byte tag. The first data PN is 4097. The [server multiplexer](../../internal/rill/std_quic_mux.go) routes by variable-length DCID mask table with non-overwriting registration and entry-pointer unregistration, and scopes outgoing bootstrap suppression by `(peerAddrPort, ClientDCID)` with reference counting. It distinguishes fast packets by four-byte PN encoding and reconstructed PN ≥ 4096. The receiver also accepts a length-bearing DATAGRAM (`0x31`) and recognizes CONNECTION_CLOSE (`0x1c` or `0x1d`).

## 4. Rill frames

Concatenate frames without a count. Each frame starts with a one-byte type, shown in hexadecimal in the table. `uN` denotes an unsigned big-endian N-bit integer, `varint` denotes an RFC 9000 variable-length integer, `V` denotes a `varint` byte count followed by that many bytes, and `n × (…)` repeats the group. [ParseFrames](../../internal/rill/wire.go) stops on an unknown type, invalid length or truncated field. Earlier frames may already have been dispatched.

| Type | Frame | Fields in order after the type |
| --- | --- | --- |
| `00` | Padding | None |
| `01` | StreamOpen | `stream varint, address V, initialData V` |
| `02` / `05` | StreamAccept / StreamReset | `stream varint, statusOrCode u8` |
| `04` | StreamWindow | `stream varint, maxOffset varint` |
| `06` | PathAck | `lane varint, largest varint, cumDelta varint, delayUS varint, rxMonoUS u32, bitmap u64, n u8, n × (gap varint, run varint)`, n ≤ 24 |
| `07` | PathAckClean | `lane varint, largest varint, delayUS varint, rxMonoUS u32` (contiguous ACK when `cumAck == largest`) |
| `09` | Datagram | `flow varint, address V, payload V` |
| `0a` / `0b` | Ping / Pong | `token u64, padLen varint, padLen × 0x00` |
| `0c` | LaneRetire | `lane varint` |
| `0e` | DropWindow | `low u16, high u16` |
| `0f` | QoSHint | `flags u8` (bit 0: `WantTCP`, bit 1: `UDPDegraded`) |
| `15` | SymTail | `symID varint, innerFrames` (consumes remainder of packet) |
| `16` | SymLen | `symID varint, innerFrames V` |
| `18` | SymAck | `cumSym varint, highestDelta varint, rxBitmap u64` (anchored upward from `cumSym + 1`) |
| `19` | SymSkip | `symID varint` |
| `30`–`37` | StreamData | `stream varint, [offset varint if type&0x04], [len varint if type&0x02], data` (bit 0: FIN, bit 1: HAS_LEN, bit 2: HAS_OFF) |

Client stream IDs start at 1 and advance by 2. StreamOpen carries a `host:port` address of 1–270 bytes and initial data at offset zero. StreamAccept status 0 indicates success and 5 indicates dial failure. Datagram addresses can be empty and have the same maximum length. PathAck bitmap bit `k` refers to `largest - 1 - k`.

`SymTail` and `SymLen` carry original frames under a session-wide symbol ID. A retransmission keeps that ID so the receiver can discard duplicates. In `SymAck`, bit `k` acknowledges `cumSym + 1 + k`. When a smaller path MTU requires splitting a symbol, the sender retires its old ID with `SymSkip` and sends the pieces under new IDs. See [selective retransmission](../../internal/rill/arq.go).

## 5. Acknowledgments and recovery

- **Per lane**. `cumAck = largest - cumDelta` acknowledges the contiguous prefix. Beyond the 64 bitmap positions, start a cursor at `largest - 65` when `largest > 65`. For each range, skip `gap` packet numbers downward and acknowledge the next `run` numbers in descending order. Both range values must fit in 16 bits. The sender can omit older ranges to stay within the ACK budget.
- **Per session and direction**. `highestDelta` is the distance from `cumSym` to the highest observed symbol. The cumulative prefix and set bitmap bits confirm receipt or retirement. A zero bit alone supplies no loss verdict. Paths can have different delays.
- **Per attempt**. A retry gets a fresh packet number on its sending lane. Either a path ACK for an attempt or a symbol ACK can stop further retries. A late ACK may arrive after a retry was sent. Standalone `Datagram` frames have no symbol ID and do not enter this recovery loop.
