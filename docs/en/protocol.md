# Rill/3 wire protocol

[简体中文](../zh-CN/protocol.md) · **English**

This specification covers **authentication version 4** in the current Go implementation of Rill/3. It includes standard QUIC with the optional Fast1RTT handoff and TLS over TCP. Legacy covers, Fake-TCP, subscription formats and coding or congestion-control algorithms are outside its scope. The [formal model](../../formal/README.md) documents its assumptions and the scope of verification separately.

## 1. Transport and authentication

Each lane opens its own TLS 1.3 connection with **session resumption disabled** (`SessionTicketsDisabled: true` on both endpoints, no `ClientSessionCache`, and explicit rejection of `DidResume`). Both transports offer `X25519MLKEM768` and `X25519`. During every full handshake, the client checks the leaf certificate's Ed25519 public key against its configured server key. The server does not request a TLS client certificate. The client authenticates in the first application message.

| Transport | ALPN | Where to send the request and read the response |
| --- | --- | --- |
| [QUIC](../../internal/rill/std_quic.go) | `h3` | First client-initiated bidirectional stream (normally stream 0). Close the stream after authentication. |
| [TCP](../../internal/rill/rail_reality.go) | `h2`, `http/1.1` | Start of the decrypted byte stream. Continue on that stream for data. |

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

### Optional QUIC metadata · 40 bytes

If the request sets Fast1RTT, append the following bytes immediately after the signature on the same stream. QUIC protects this extension. The signed prefix includes the flag and ends before the extension.

| Request bytes | Value | Use |
| --- | --- | --- |
| `[92,124)` | TLS ClientRandom | Matched against this connection's isolated `KeyLogWriter` entry to obtain its directional application traffic secrets |
| `[124,128)` | ClientDCID | Destination CID for server → client (must match a four-byte CID observed by this connection's QUIC tracer) |
| `[128,132)` | ServerDCID | Destination CID for client → server (must match a four-byte CID observed by this connection's QUIC tracer) |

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

The non-Cubic client offers Fast1RTT only when this connection has both directional TLS application traffic secrets, its QUIC tracer observed the negotiated four-byte CIDs, bootstrap 1-RTT send/receive packet numbers remain strictly below `3840` (`4096 - 256`), and no `KeyPhase` key update has occurred. The server independently verifies those per-connection metadata and PN bounds and accepts only if `TryRegisterFast` claims the four-byte `ServerDCID` without overwriting an active entry. Otherwise it clears the bit and keeps the ordinary QUIC DATAGRAM transport. The client switches only after requesting the feature, receiving the bit in a successful response and initializing its local packet protection. TCP never switches.

[Fast1RTT](../../internal/rill/std_quic_fast1rtt.go) uses this connection's directional TLS application traffic secrets and negotiated cipher suite for QUIC packet and header protection (single key phase `KeyPhase=0`; RFC 9001 §6 key updates are not implemented). The sender uses a short header (`0x43` before protection), a four-byte destination CID, a four-byte truncated QUIC PN and a 16-byte tag. The first data PN is 4097. The [server multiplexer](../../internal/rill/std_quic_mux.go) routes by DCID with non-overwriting registration and entry-pointer unregistration, and scopes outgoing bootstrap suppression by `(peerAddrPort, ClientDCID)` with reference counting. It distinguishes fast packets by four-byte PN encoding and reconstructed PN ≥ 4096. The receiver also accepts a length-bearing DATAGRAM (`0x31`) and recognizes CONNECTION_CLOSE (`0x1c` or `0x1d`).

## 4. Rill frames

Concatenate frames without a count. Each frame starts with a one-byte type, shown in hexadecimal in the table. `uN` denotes an N-bit integer. A `B` field starts with a `u16` byte count followed by that many bytes. The notation `n × (…)` repeats the group. [ParseFrames](../../internal/rill/wire.go) stops on an unknown type, invalid length or truncated field. Earlier frames may already have been dispatched.

| Type | Frame | Fields in order after the type |
| --- | --- | --- |
| `00` | Padding | None |
| `01` | StreamOpen | `stream u32, address B, initialData B` |
| `02` / `05` | StreamAccept / StreamReset | `stream u32, statusOrCode u8` |
| `03` | StreamData | `stream u32, flags u8, offset u64, data B`. Bit 0 signals FIN. |
| `04` | StreamWindow | `stream u32, maxOffset u64` |
| `06` | Ack | `lane u32, largest u64, cumulative u64, delayUS u32, rxMonoUS u32, bitmap u64, n u8, n × (gap u16, run u16)`, n ≤ 24 |
| `07` / `0f` | FEC source / fast source | `symbol u32, innerFrames B` |
| `08` / `10` | FEC repair / fast repair | `base u32, window u8, seed u16, repair B`, window 1–32 |
| `09` | Datagram | `flow u32, address B, payload B` |
| `0a` / `0b` | Ping / Pong | `token u64, padding B` |
| `0c` | LaneRetire | `lane u32` |
| `0d` / `11` | FEC ACK / fast ACK | `largest u32, cumulative u32, bitmap u64` |
| `0e` | DropWindow | `low u16, high u16` |
| `12` | StripeSource | `stripe u32, index u8, flags u8, innerFrames B` |
| `13` | StripeRepair | `stripe u32, count u8, flags u8, seed u16, repair B` |
| `14` | StripeAck | `flags u8, cumulative u32, highest u32, n u8, n × (stripe u32, missing u8)`, n ≤ 16 |

Client stream IDs start at 1 and advance by 2. StreamOpen carries a `host:port` address of 1–270 bytes and initial data at offset zero. StreamAccept status 0 indicates success and 5 indicates dial failure. Datagram addresses can be empty and have the same maximum length. ACK bitmap bit `k` refers to `largest - 1 - k`. For stripe flags and limits see [stripe_fec.go](../../internal/rill/stripe_fec.go).
