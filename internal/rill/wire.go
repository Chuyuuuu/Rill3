package rill

import (
	"sync"
)

const (
	WireHeaderLen     = 13 // 8B lane_token + 1B flags + 4B pkt_num_low
	WireTagLen        = 16
	WireOverhead      = WireHeaderLen + WireTagLen // 29B (Raw diagnostic cover)
	MinSafeDatagram   = 1200                       // Safe without fragmentation on all IPv4/IPv6 paths
	MidProbeDatagram  = 1360
	WideProbeDatagram = 1440 // 1440 + 28 = 1468B < 1492B PPPoE MTU
	MaxWireDatagram   = 1500
	MaxPlaintext      = MaxWireDatagram - MaxWireOverhead // 1468B
)

// Rill/4 compact inner frame types.
const (
	FramePadding      byte = 0x00
	FrameStreamOpen   byte = 0x01
	FrameStreamAccept byte = 0x02
	FrameStreamWindow byte = 0x04
	FrameStreamReset  byte = 0x05
	FramePathAck      byte = 0x06 // Full path SACK (with bitmap + varint SACK ranges + OWD rxMonoUS)
	FramePathAckClean byte = 0x07 // Ultra-compact contiguous path ACK (12B when cumAck == largest)
	FrameDatagram     byte = 0x09
	FramePing         byte = 0x0A
	FramePong         byte = 0x0B
	FrameLaneRetire   byte = 0x0C
	FrameDropWindow   byte = 0x0E
	FrameQoSHint      byte = 0x0F // Peer-side QoS degradation / TCP rescue advisory (1-byte bitmask)

	// Selectively retransmitted frames.
	FrameSymTail byte = 0x15 // symID:varint || innerFrames (consumes rest of packet; zero length field!)
	FrameSymLen  byte = 0x16 // symID:varint || len:varint || innerFrames (used when trailing frames/padding follow)

	FrameSymAck  byte = 0x18 // cumSym:varint || highestDelta:varint || rxBitmap:u64 (anchored upward from cumSym+1)
	FrameSymSkip byte = 0x19 // symID:varint (retires an oversized/split symbol so receiver advances cumSym)

	// Compact QUIC-style flag-packed stream data frames: 0x30..0x37.
	// bit 0: FIN, bit 1: HAS_LEN (0 = consumes remainder of inner payload), bit 2: HAS_OFF (0 = offset 0).
	FrameStreamDataBase byte = 0x30
	FrameStreamData     byte = 0x30 // Canonical kind identifier in txItem / Frame.Type
)

const (
	StreamFlagFIN    byte = 1 << 0
	streamFlagHasLen byte = 1 << 1
	streamFlagHasOff byte = 1 << 2
)

const (
	QoSHintWantTCP     byte = 1 << 0 // Peer sender observes sustained UDP throttling/degradation while !appLimited
	QoSHintUDPDegraded byte = 1 << 1 // Peer sender proved group-wide / full-IP UDP degradation
)

const MaxAckRanges = 24

var (
	wirePool  = sync.Pool{New: func() any { return new([MaxWireDatagram]byte) }}
	plainPool = sync.Pool{New: func() any { return new([MaxPlaintext]byte) }}
)

func getWireBuf() *[MaxWireDatagram]byte  { return wirePool.Get().(*[MaxWireDatagram]byte) }
func putWireBuf(b *[MaxWireDatagram]byte) { wirePool.Put(b) }

func getPlainBuf() *[MaxPlaintext]byte  { return plainPool.Get().(*[MaxPlaintext]byte) }
func putPlainBuf(b *[MaxPlaintext]byte) { plainPool.Put(b) }

// AckRange represents an extra SACK gap/run beyond the 64-bit fast bitmap.
type AckRange struct {
	Gap uint16 // packets missing below previous range
	Len uint16 // consecutive packets acked
}

// Frame is a zero-copy view over a decoded inner frame inside plaintext.
type Frame struct {
	Type byte

	// Stream / Datagram fields
	StreamID uint32
	Flags    byte
	Offset   uint64
	Addr     string
	Data     []byte
	Status   byte

	// PathAck fields
	LaneID       uint32
	LargestAcked uint64
	CumAcked     uint64
	AckDelayUS   uint32
	RxMonoUS     uint32 // receiver monotonic us timestamp at LargestAcked arrival -> pure forward OWD
	AckBitmap    uint64
	AckRanges    []AckRange

	// Reliable frame ID and original payload.
	SymID uint32
	Body  []byte

	// SymAck fields (anchored upward from CumSym + 1)
	CumSym     uint32
	HighestSym uint32
	SymBitmap  uint64

	// Ping / Pong / DropWindow / QoSHint fields
	Token    uint64
	DropLow  uint16
	DropHigh uint16
	QoSHint  byte
}

// quicVarintLen returns the encoded RFC 9000 varint byte length of v.
func quicVarintLen(v uint64) int {
	switch {
	case v < (1 << 6):
		return 1
	case v < (1 << 14):
		return 2
	case v < (1 << 30):
		return 4
	default:
		return 8
	}
}

// --- Frame Encoders (append to caller buffer, zero heap allocation) ---

func AppendStreamOpen(dst []byte, streamID uint32, addr string, initialData []byte) []byte {
	dst = append(dst, FrameStreamOpen)
	dst = appendQUICVarint(dst, uint64(streamID))
	dst = appendQUICVarint(dst, uint64(len(addr)))
	dst = append(dst, addr...)
	dst = appendQUICVarint(dst, uint64(len(initialData)))
	dst = append(dst, initialData...)
	return dst
}

func AppendStreamAccept(dst []byte, streamID uint32, status byte) []byte {
	dst = append(dst, FrameStreamAccept)
	dst = appendQUICVarint(dst, uint64(streamID))
	dst = append(dst, status)
	return dst
}

// AppendStreamData encodes a compact Varint stream data frame.
// When isTail is true, omits the length field so the payload consumes the rest of the container (saves 2B).
func AppendStreamData(dst []byte, streamID uint32, fin bool, offset uint64, data []byte, isTail bool) []byte {
	kind := FrameStreamDataBase
	if fin {
		kind |= StreamFlagFIN
	}
	if !isTail {
		kind |= streamFlagHasLen
	}
	if offset != 0 {
		kind |= streamFlagHasOff
	}
	dst = append(dst, kind)
	dst = appendQUICVarint(dst, uint64(streamID))
	if offset != 0 {
		dst = appendQUICVarint(dst, offset)
	}
	if !isTail {
		dst = appendQUICVarint(dst, uint64(len(data)))
	}
	dst = append(dst, data...)
	return dst
}

// StreamDataHeaderLen computes the exact wire header length of AppendStreamData.
func StreamDataHeaderLen(streamID uint32, offset uint64, dataLen int, isTail bool) int {
	n := 1 + quicVarintLen(uint64(streamID))
	if offset != 0 {
		n += quicVarintLen(offset)
	}
	if !isTail {
		n += quicVarintLen(uint64(dataLen))
	}
	return n
}

func AppendStreamWindow(dst []byte, streamID uint32, maxOffset uint64) []byte {
	dst = append(dst, FrameStreamWindow)
	dst = appendQUICVarint(dst, uint64(streamID))
	dst = appendQUICVarint(dst, maxOffset)
	return dst
}

func AppendStreamReset(dst []byte, streamID uint32, code byte) []byte {
	dst = append(dst, FrameStreamReset)
	dst = appendQUICVarint(dst, uint64(streamID))
	dst = append(dst, code)
	return dst
}

// AppendPathAck appends an ultra-compact Varint per-path ACK frame with pure forward OWD timestamp.
// When cumAck == largest (contiguous delivery, no gaps), emits the 12B FramePathAckClean fast form.
func AppendPathAck(dst []byte, laneID uint32, largest, cumAck uint64, delayUS, rxMonoUS uint32, bitmap uint64, ranges []AckRange) []byte {
	if cumAck >= largest && len(ranges) == 0 {
		dst = append(dst, FramePathAckClean)
		dst = appendQUICVarint(dst, uint64(laneID))
		dst = appendQUICVarint(dst, largest)
		dst = appendQUICVarint(dst, uint64(delayUS))
		dst = be.AppendUint32(dst, rxMonoUS)
		return dst
	}
	if len(ranges) > MaxAckRanges {
		ranges = ranges[:MaxAckRanges]
	}
	dst = append(dst, FramePathAck)
	dst = appendQUICVarint(dst, uint64(laneID))
	dst = appendQUICVarint(dst, largest)
	dst = appendQUICVarint(dst, largest-cumAck)
	dst = appendQUICVarint(dst, uint64(delayUS))
	dst = be.AppendUint32(dst, rxMonoUS)
	dst = be.AppendUint64(dst, bitmap)
	dst = append(dst, byte(len(ranges)))
	for _, r := range ranges {
		dst = appendQUICVarint(dst, uint64(r.Gap))
		dst = appendQUICVarint(dst, uint64(r.Len))
	}
	return dst
}

// AppendSymTail wraps reliable inner frames as the final payload of a datagram (no length field!).
func AppendSymTail(dst []byte, symID uint32, innerFrames []byte) []byte {
	dst = append(dst, FrameSymTail)
	dst = appendQUICVarint(dst, uint64(symID))
	dst = append(dst, innerFrames...)
	return dst
}

// AppendSymLen wraps reliable inner frames with an explicit Varint length (when trailing padding/frames follow).
func AppendSymLen(dst []byte, symID uint32, innerFrames []byte) []byte {
	dst = append(dst, FrameSymLen)
	dst = appendQUICVarint(dst, uint64(symID))
	dst = appendQUICVarint(dst, uint64(len(innerFrames)))
	dst = append(dst, innerFrames...)
	return dst
}

// SymHeaderLen returns the header size of AppendSymTail or AppendSymLen.
func SymHeaderLen(symID uint32, innerLen int, isTail bool) int {
	n := 1 + quicVarintLen(uint64(symID))
	if !isTail {
		n += quicVarintLen(uint64(innerLen))
	}
	return n
}

// AppendSymAck appends a compact session-level symbol ACK anchored upward from cumSym+1.
func AppendSymAck(dst []byte, cumSym, highestSym uint32, rxBitmap uint64) []byte {
	var delta uint32
	if highestSym > cumSym {
		delta = highestSym - cumSym
	}
	dst = append(dst, FrameSymAck)
	dst = appendQUICVarint(dst, uint64(cumSym))
	dst = appendQUICVarint(dst, uint64(delta))
	dst = be.AppendUint64(dst, rxBitmap)
	return dst
}

func AppendSymSkip(dst []byte, symID uint32) []byte {
	dst = append(dst, FrameSymSkip)
	dst = appendQUICVarint(dst, uint64(symID))
	return dst
}

func AppendDatagram(dst []byte, flowID uint32, addr string, payload []byte) []byte {
	dst = append(dst, FrameDatagram)
	dst = appendQUICVarint(dst, uint64(flowID))
	dst = appendQUICVarint(dst, uint64(len(addr)))
	dst = append(dst, addr...)
	dst = appendQUICVarint(dst, uint64(len(payload)))
	dst = append(dst, payload...)
	return dst
}

func AppendPing(dst []byte, token uint64, padLen int) []byte {
	dst = append(dst, FramePing)
	dst = be.AppendUint64(dst, token)
	dst = appendQUICVarint(dst, uint64(padLen))
	for range padLen {
		dst = append(dst, 0)
	}
	return dst
}

func AppendPong(dst []byte, token uint64, padLen int) []byte {
	dst = append(dst, FramePong)
	dst = be.AppendUint64(dst, token)
	dst = appendQUICVarint(dst, uint64(padLen))
	for range padLen {
		dst = append(dst, 0)
	}
	return dst
}

func AppendLaneRetire(dst []byte, laneID uint32) []byte {
	dst = append(dst, FrameLaneRetire)
	dst = appendQUICVarint(dst, uint64(laneID))
	return dst
}

func AppendDropWindow(dst []byte, low, high uint16) []byte {
	dst = append(dst, FrameDropWindow)
	dst = be.AppendUint16(dst, low)
	dst = be.AppendUint16(dst, high)
	return dst
}

func AppendQoSHint(dst []byte, flags byte) []byte {
	dst = append(dst, FrameQoSHint, flags)
	return dst
}

func AppendPadding(dst []byte, n int) []byte {
	if n <= 0 {
		return dst
	}
	start := len(dst)
	if cap(dst)-start >= n {
		dst = dst[:start+n]
		clear(dst[start:])
		return dst
	}
	return append(dst, make([]byte, n)...)
}

// ParseFrames iterates through all coalesced Rill/4 frames in plain.
func ParseFrames(plain []byte, fn func(Frame) error) error {
	pos := 0
	n := len(plain)
	// 回调可保留切片。仅在遇到完整路径 ACK 时分配，仍由本次解析独占。
	var rangeBuf *[MaxAckRanges]AckRange

	for pos < n {
		kind := plain[pos]
		pos++
		if kind >= FrameStreamDataBase && kind <= FrameStreamDataBase+0x07 {
			flags := kind & 0x07
			sid, c1, ok1 := consumeQUICVarint(plain[pos:])
			if !ok1 || sid > 0xFFFFFFFF {
				return errWire
			}
			pos += c1
			var off uint64
			if flags&streamFlagHasOff != 0 {
				v, c2, ok2 := consumeQUICVarint(plain[pos:])
				if !ok2 {
					return errWire
				}
				off = v
				pos += c2
			}
			var data []byte
			if flags&streamFlagHasLen != 0 {
				dlen, c3, ok3 := consumeQUICVarint(plain[pos:])
				if !ok3 || pos+c3+int(dlen) > n {
					return errWire
				}
				pos += c3
				data = plain[pos : pos+int(dlen)]
				pos += int(dlen)
			} else {
				data = plain[pos:n]
				pos = n
			}
			if err := fn(Frame{
				Type:     FrameStreamData,
				StreamID: uint32(sid),
				Flags:    flags & StreamFlagFIN,
				Offset:   off,
				Data:     data,
			}); err != nil {
				return err
			}
			continue
		}

		switch kind {
		case FramePadding:
			continue
		case FrameStreamOpen:
			sid, c1, ok1 := consumeQUICVarint(plain[pos:])
			if !ok1 || sid > 0xFFFFFFFF {
				return errWire
			}
			pos += c1
			alen, c2, ok2 := consumeQUICVarint(plain[pos:])
			if !ok2 || alen == 0 || alen > 270 || pos+c2+int(alen) > n {
				return errWire
			}
			pos += c2
			addr := string(plain[pos : pos+int(alen)])
			pos += int(alen)
			dlen, c3, ok3 := consumeQUICVarint(plain[pos:])
			if !ok3 || pos+c3+int(dlen) > n {
				return errWire
			}
			pos += c3
			data := plain[pos : pos+int(dlen)]
			pos += int(dlen)
			if err := fn(Frame{Type: kind, StreamID: uint32(sid), Addr: addr, Data: data}); err != nil {
				return err
			}
		case FrameStreamAccept, FrameStreamReset:
			sid, c1, ok1 := consumeQUICVarint(plain[pos:])
			if !ok1 || sid > 0xFFFFFFFF || pos+c1+1 > n {
				return errWire
			}
			pos += c1
			st := plain[pos]
			pos++
			if err := fn(Frame{Type: kind, StreamID: uint32(sid), Status: st}); err != nil {
				return err
			}
		case FrameStreamWindow:
			sid, c1, ok1 := consumeQUICVarint(plain[pos:])
			if !ok1 || sid > 0xFFFFFFFF {
				return errWire
			}
			pos += c1
			off, c2, ok2 := consumeQUICVarint(plain[pos:])
			if !ok2 {
				return errWire
			}
			pos += c2
			if err := fn(Frame{Type: kind, StreamID: uint32(sid), Offset: off}); err != nil {
				return err
			}
		case FramePathAckClean:
			lid, c1, ok1 := consumeQUICVarint(plain[pos:])
			if !ok1 || lid > 0xFFFFFFFF {
				return errWire
			}
			pos += c1
			largest, c2, ok2 := consumeQUICVarint(plain[pos:])
			if !ok2 {
				return errWire
			}
			pos += c2
			delayUS, c3, ok3 := consumeQUICVarint(plain[pos:])
			if !ok3 || delayUS > 0xFFFFFFFF || pos+c3+4 > n {
				return errWire
			}
			pos += c3
			rxMonoUS := be.Uint32(plain[pos:])
			pos += 4
			if err := fn(Frame{
				Type:         FramePathAck,
				LaneID:       uint32(lid),
				LargestAcked: largest,
				CumAcked:     largest,
				AckDelayUS:   uint32(delayUS),
				RxMonoUS:     rxMonoUS,
				AckBitmap:    ^uint64(0),
			}); err != nil {
				return err
			}
		case FramePathAck:
			lid, c1, ok1 := consumeQUICVarint(plain[pos:])
			if !ok1 || lid > 0xFFFFFFFF {
				return errWire
			}
			pos += c1
			largest, c2, ok2 := consumeQUICVarint(plain[pos:])
			if !ok2 {
				return errWire
			}
			pos += c2
			cumDelta, c3, ok3 := consumeQUICVarint(plain[pos:])
			if !ok3 || cumDelta > largest {
				return errWire
			}
			pos += c3
			delayUS, c4, ok4 := consumeQUICVarint(plain[pos:])
			if !ok4 || delayUS > 0xFFFFFFFF || pos+c4+13 > n {
				return errWire
			}
			pos += c4
			rxMonoUS := be.Uint32(plain[pos:])
			bitmap := be.Uint64(plain[pos+4:])
			rc := int(plain[pos+12])
			pos += 13
			if rc > MaxAckRanges {
				return errWire
			}
			if rangeBuf == nil {
				rangeBuf = new([MaxAckRanges]AckRange)
			}
			for i := range rc {
				g, cg, okg := consumeQUICVarint(plain[pos:])
				if !okg || g > 0xFFFF {
					return errWire
				}
				pos += cg
				l, cl, okl := consumeQUICVarint(plain[pos:])
				if !okl || l > 0xFFFF {
					return errWire
				}
				pos += cl
				rangeBuf[i] = AckRange{Gap: uint16(g), Len: uint16(l)}
			}
			if err := fn(Frame{
				Type:         FramePathAck,
				LaneID:       uint32(lid),
				LargestAcked: largest,
				CumAcked:     largest - cumDelta,
				AckDelayUS:   uint32(delayUS),
				RxMonoUS:     rxMonoUS,
				AckBitmap:    bitmap,
				AckRanges:    rangeBuf[:rc],
			}); err != nil {
				return err
			}
		case FrameSymTail:
			sid, c1, ok1 := consumeQUICVarint(plain[pos:])
			if !ok1 || sid == 0 || sid > 0xFFFFFFFF {
				return errWire
			}
			pos += c1
			body := plain[pos:n]
			pos = n
			if err := fn(Frame{Type: FrameSymTail, SymID: uint32(sid), Body: body}); err != nil {
				return err
			}
		case FrameSymLen:
			sid, c1, ok1 := consumeQUICVarint(plain[pos:])
			if !ok1 || sid == 0 || sid > 0xFFFFFFFF {
				return errWire
			}
			pos += c1
			blen, c2, ok2 := consumeQUICVarint(plain[pos:])
			if !ok2 || pos+c2+int(blen) > n {
				return errWire
			}
			pos += c2
			body := plain[pos : pos+int(blen)]
			pos += int(blen)
			if err := fn(Frame{Type: FrameSymTail, SymID: uint32(sid), Body: body}); err != nil {
				return err
			}
		case FrameSymAck:
			cumSym, c1, ok1 := consumeQUICVarint(plain[pos:])
			if !ok1 || cumSym > 0xFFFFFFFF {
				return errWire
			}
			pos += c1
			delta, c2, ok2 := consumeQUICVarint(plain[pos:])
			if !ok2 || cumSym+delta > 0xFFFFFFFF || pos+c2+8 > n {
				return errWire
			}
			pos += c2
			bm := be.Uint64(plain[pos:])
			pos += 8
			if err := fn(Frame{
				Type:       FrameSymAck,
				CumSym:     uint32(cumSym),
				HighestSym: uint32(cumSym + delta),
				SymBitmap:  bm,
			}); err != nil {
				return err
			}
		case FrameSymSkip:
			sid, c1, ok1 := consumeQUICVarint(plain[pos:])
			if !ok1 || sid == 0 || sid > 0xFFFFFFFF {
				return errWire
			}
			pos += c1
			if err := fn(Frame{Type: FrameSymSkip, SymID: uint32(sid)}); err != nil {
				return err
			}
		case FrameDatagram:
			fid, c1, ok1 := consumeQUICVarint(plain[pos:])
			if !ok1 || fid > 0xFFFFFFFF {
				return errWire
			}
			pos += c1
			alen, c2, ok2 := consumeQUICVarint(plain[pos:])
			if !ok2 || alen > 270 || pos+c2+int(alen) > n {
				return errWire
			}
			pos += c2
			addr := string(plain[pos : pos+int(alen)])
			pos += int(alen)
			dlen, c3, ok3 := consumeQUICVarint(plain[pos:])
			if !ok3 || pos+c3+int(dlen) > n {
				return errWire
			}
			pos += c3
			data := plain[pos : pos+int(dlen)]
			pos += int(dlen)
			if err := fn(Frame{Type: kind, StreamID: uint32(fid), Addr: addr, Data: data}); err != nil {
				return err
			}
		case FramePing, FramePong:
			if pos+8 > n {
				return errWire
			}
			tok := be.Uint64(plain[pos:])
			pos += 8
			plen, c1, ok1 := consumeQUICVarint(plain[pos:])
			if !ok1 || pos+c1+int(plen) > n {
				return errWire
			}
			pos += c1 + int(plen)
			if err := fn(Frame{Type: kind, Token: tok, Offset: plen}); err != nil {
				return err
			}
		case FrameLaneRetire:
			lid, c1, ok1 := consumeQUICVarint(plain[pos:])
			if !ok1 || lid > 0xFFFFFFFF {
				return errWire
			}
			pos += c1
			if err := fn(Frame{Type: kind, LaneID: uint32(lid)}); err != nil {
				return err
			}
		case FrameDropWindow:
			if pos+4 > n {
				return errWire
			}
			lo := be.Uint16(plain[pos:])
			hi := be.Uint16(plain[pos+2:])
			pos += 4
			if err := fn(Frame{Type: kind, DropLow: lo, DropHigh: hi}); err != nil {
				return err
			}
		case FrameQoSHint:
			if pos+1 > n {
				return errWire
			}
			flags := plain[pos]
			pos++
			if err := fn(Frame{Type: kind, QoSHint: flags}); err != nil {
				return err
			}
		default:
			return errWire
		}
	}
	return nil
}
