package rill

import (
	"sync"
)

const (
	WireHeaderLen    = 13 // 8B lane_token + 1B flags + 4B pkt_num_low
	WireTagLen       = 16
	WireOverhead     = WireHeaderLen + WireTagLen // 29B (vs 46B in Rill/1)
	IPv4UDPOverhead  = 28
	IPv6UDPOverhead  = 48
	MinSafeDatagram  = 1200 // Safe without fragmentation on all IPv4/IPv6 paths
	MidProbeDatagram = 1360
	WideProbeDatagram = 1440 // 1440 + 28 = 1468B < 1492B PPPoE MTU
	MaxWireDatagram  = 1500
	MaxPlaintext     = MaxWireDatagram - MaxWireOverhead // 1468B (fits Raw, QUIC, and WebRTC covers safely)
)

// Inner coalesced frame types inside an encrypted data datagram.
const (
	FramePadding      byte = 0x00
	FrameStreamOpen   byte = 0x01
	FrameStreamAccept byte = 0x02
	FrameStreamData   byte = 0x03
	FrameStreamWindow byte = 0x04
	FrameStreamReset  byte = 0x05
	FrameAck          byte = 0x06
	FrameFecSource    byte = 0x07
	FrameFecRepair    byte = 0x08
	FrameDatagram     byte = 0x09
	FramePing         byte = 0x0A
	FramePong         byte = 0x0B
	FrameLaneRetire     byte = 0x0C
	FrameFecAck         byte = 0x0D
	FrameDropWindow     byte = 0x0E
	FrameFastFecSource  byte = 0x0F
	FrameFastFecRepair  byte = 0x10
	FrameFastFecAck     byte = 0x11
	FrameStripeSource   byte = 0x12
	FrameStripeRepair   byte = 0x13
	FrameStripeAck      byte = 0x14
)

const (
	StreamFlagFIN byte = 1 << 0
)

var (
	wirePool  = sync.Pool{New: func() any { return new([MaxWireDatagram]byte) }}
	plainPool = sync.Pool{New: func() any { return new([MaxPlaintext]byte) }}
)

func getWireBuf() *[MaxWireDatagram]byte { return wirePool.Get().(*[MaxWireDatagram]byte) }
func putWireBuf(b *[MaxWireDatagram]byte) { wirePool.Put(b) }

func getPlainBuf() *[MaxPlaintext]byte { return plainPool.Get().(*[MaxPlaintext]byte) }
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

	// Ack fields
	LaneID       uint32
	LargestAcked uint64
	CumAcked     uint64 // every pktNum <= CumAcked on this lane is guaranteed received!
	AckDelayUS   uint32
	RxMonoUS     uint32 // receiver monotonic clock (us since session epoch) at LargestAcked arrival -> pure OWD!
	AckBitmap    uint64
	AckRanges    []AckRange

	// FEC fields
	FecSymID   uint32
	FecBase    uint32
	FecWinLen  uint8
	FecSeed    uint16
	FecBody    []byte

	// Disjoint-Stripe RLNC + HARQ fields
	StripeID      uint32
	StripeIdx     uint8
	StripeCount   uint8
	StripeFlags   uint8
	StripeCumDone uint32
	StripeHighest uint32
	StripeNacks   []StripeNack

	// Ping / Pong / Retire / FecAck / DropWindow fields
	Token      uint64
	FecLargest uint32
	FecCumSym  uint32
	FecBitmap  uint64
	DropLow    uint16
	DropHigh   uint16
}

// --- Frame Encoders (append to caller buffer, zero heap allocation) ---

func AppendStreamOpen(dst []byte, streamID uint32, addr string, initialData []byte) []byte {
	dst = append(dst, FrameStreamOpen)
	dst = be.AppendUint32(dst, streamID)
	dst = be.AppendUint16(dst, uint16(len(addr)))
	dst = append(dst, addr...)
	dst = be.AppendUint16(dst, uint16(len(initialData)))
	dst = append(dst, initialData...)
	return dst
}

func AppendStreamAccept(dst []byte, streamID uint32, status byte) []byte {
	dst = append(dst, FrameStreamAccept)
	dst = be.AppendUint32(dst, streamID)
	dst = append(dst, status)
	return dst
}

func AppendStreamData(dst []byte, streamID uint32, fin bool, offset uint64, data []byte) []byte {
	var flags byte
	if fin {
		flags |= StreamFlagFIN
	}
	dst = append(dst, FrameStreamData)
	dst = be.AppendUint32(dst, streamID)
	dst = append(dst, flags)
	dst = be.AppendUint64(dst, offset)
	dst = be.AppendUint16(dst, uint16(len(data)))
	dst = append(dst, data...)
	return dst
}

func AppendStreamWindow(dst []byte, streamID uint32, maxOffset uint64) []byte {
	dst = append(dst, FrameStreamWindow)
	dst = be.AppendUint32(dst, streamID)
	dst = be.AppendUint64(dst, maxOffset)
	return dst
}

func AppendStreamReset(dst []byte, streamID uint32, code byte) []byte {
	dst = append(dst, FrameStreamReset)
	dst = be.AppendUint32(dst, streamID)
	dst = append(dst, code)
	return dst
}

const MaxAckRanges = 24

func AppendAck(dst []byte, laneID uint32, largest, cumAck uint64, delayUS, rxMonoUS uint32, bitmap uint64, ranges []AckRange) []byte {
	if len(ranges) > MaxAckRanges {
		ranges = ranges[:MaxAckRanges]
	}
	dst = append(dst, FrameAck)
	dst = be.AppendUint32(dst, laneID)
	dst = be.AppendUint64(dst, largest)
	dst = be.AppendUint64(dst, cumAck)
	dst = be.AppendUint32(dst, delayUS)
	dst = be.AppendUint32(dst, rxMonoUS)
	dst = be.AppendUint64(dst, bitmap)
	dst = append(dst, byte(len(ranges)))
	for _, r := range ranges {
		dst = be.AppendUint16(dst, r.Gap)
		dst = be.AppendUint16(dst, r.Len)
	}
	return dst
}

// AppendFecSource wraps protected inner frames with a 7-byte FEC source tag.
func AppendFecSource(dst []byte, symID uint32, innerFrames []byte) []byte {
	return appendFecSourceKind(dst, FrameFecSource, symID, innerFrames)
}

func AppendFastFecSource(dst []byte, symID uint32, innerFrames []byte) []byte {
	return appendFecSourceKind(dst, FrameFastFecSource, symID, innerFrames)
}

func appendFecSourceKind(dst []byte, kind byte, symID uint32, innerFrames []byte) []byte {
	dst = append(dst, kind)
	dst = be.AppendUint32(dst, symID)
	dst = be.AppendUint16(dst, uint16(len(innerFrames)))
	dst = append(dst, innerFrames...)
	return dst
}

// AppendFecRepair appends a sliding-window RLNC repair frame.
func AppendFecRepair(dst []byte, baseSym uint32, winLen uint8, seed uint16, repairBytes []byte) []byte {
	return appendFecRepairKind(dst, FrameFecRepair, baseSym, winLen, seed, repairBytes)
}

func AppendFastFecRepair(dst []byte, baseSym uint32, winLen uint8, seed uint16, repairBytes []byte) []byte {
	return appendFecRepairKind(dst, FrameFastFecRepair, baseSym, winLen, seed, repairBytes)
}

func appendFecRepairKind(dst []byte, kind byte, baseSym uint32, winLen uint8, seed uint16, repairBytes []byte) []byte {
	dst = append(dst, kind)
	dst = be.AppendUint32(dst, baseSym)
	dst = append(dst, winLen)
	dst = be.AppendUint16(dst, seed)
	dst = be.AppendUint16(dst, uint16(len(repairBytes)))
	dst = append(dst, repairBytes...)
	return dst
}

func AppendDatagram(dst []byte, flowID uint32, addr string, payload []byte) []byte {
	dst = append(dst, FrameDatagram)
	dst = be.AppendUint32(dst, flowID)
	dst = be.AppendUint16(dst, uint16(len(addr)))
	dst = append(dst, addr...)
	dst = be.AppendUint16(dst, uint16(len(payload)))
	dst = append(dst, payload...)
	return dst
}

func AppendPing(dst []byte, token uint64, padLen int) []byte {
	dst = append(dst, FramePing)
	dst = be.AppendUint64(dst, token)
	dst = be.AppendUint16(dst, uint16(padLen))
	for range padLen {
		dst = append(dst, 0)
	}
	return dst
}

func AppendPong(dst []byte, token uint64, padLen int) []byte {
	dst = append(dst, FramePong)
	dst = be.AppendUint64(dst, token)
	dst = be.AppendUint16(dst, uint16(padLen))
	for range padLen {
		dst = append(dst, 0)
	}
	return dst
}

func AppendLaneRetire(dst []byte, laneID uint32) []byte {
	dst = append(dst, FrameLaneRetire)
	dst = be.AppendUint32(dst, laneID)
	return dst
}

// AppendFecAck acknowledges all FEC source symbols <= cumSym contiguously, plus largest
// and a 64-bit exact bitmap below largest (bit k => largest - 1 - k).
func AppendFecAck(dst []byte, largest, cumSym uint32, bitmap uint64) []byte {
	dst = append(dst, FrameFecAck)
	dst = be.AppendUint32(dst, largest)
	dst = be.AppendUint32(dst, cumSym)
	dst = be.AppendUint64(dst, bitmap)
	return dst
}

func AppendFastFecAck(dst []byte, largest, cumSym uint32, bitmap uint64) []byte {
	dst = append(dst, FrameFastFecAck)
	dst = be.AppendUint32(dst, largest)
	dst = be.AppendUint32(dst, cumSym)
	dst = be.AppendUint64(dst, bitmap)
	return dst
}

func AppendDropWindow(dst []byte, low, high uint16) []byte {
	dst = append(dst, FrameDropWindow)
	dst = be.AppendUint16(dst, low)
	dst = be.AppendUint16(dst, high)
	return dst
}

// AppendStripeSource wraps coalesced inner frames in a 9-byte disjoint-stripe RLNC source header.
func AppendStripeSource(dst []byte, stripeID uint32, idx, flags uint8, innerFrames []byte) []byte {
	dst = append(dst, FrameStripeSource)
	dst = be.AppendUint32(dst, stripeID)
	dst = append(dst, idx, flags)
	dst = be.AppendUint16(dst, uint16(len(innerFrames)))
	dst = append(dst, innerFrames...)
	return dst
}

// AppendStripeRepair appends an 11-byte header + disjoint-stripe RLNC repair symbol.
func AppendStripeRepair(dst []byte, stripeID uint32, count, flags uint8, seed uint16, repairBytes []byte) []byte {
	dst = append(dst, FrameStripeRepair)
	dst = be.AppendUint32(dst, stripeID)
	dst = append(dst, count, flags)
	dst = be.AppendUint16(dst, seed)
	dst = be.AppendUint16(dst, uint16(len(repairBytes)))
	dst = append(dst, repairBytes...)
	return dst
}

// AppendStripeAck appends a compact Receiver-Driven HARQ status frame (cumDone + missing NACKs).
func AppendStripeAck(dst []byte, flags uint8, cumDone, highest uint32, nacks []StripeNack) []byte {
	if len(nacks) > StripeMaxNacks {
		nacks = nacks[:StripeMaxNacks]
	}
	dst = append(dst, FrameStripeAck, flags)
	dst = be.AppendUint32(dst, cumDone)
	dst = be.AppendUint32(dst, highest)
	dst = append(dst, byte(len(nacks)))
	for _, nk := range nacks {
		dst = be.AppendUint32(dst, nk.StripeID)
		dst = append(dst, nk.Missing)
	}
	return dst
}

// AppendPadding appends n zero bytes of FramePadding to shape packet length distributions.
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

// ParseFrames iterates through all coalesced frames in plain without heap allocations.
func ParseFrames(plain []byte, fn func(Frame) error) error {
	pos := 0
	n := len(plain)
	var rangeBuf [MaxAckRanges]AckRange
	var nackBuf [StripeMaxNacks]StripeNack
	for pos < n {
		kind := plain[pos]
		pos++
		switch kind {
		case FramePadding:
			continue
		case FrameStreamOpen:
			if pos+6 > n {
				return errWire
			}
			sid := be.Uint32(plain[pos:])
			addrLen := int(be.Uint16(plain[pos+4:]))
			pos += 6
			if addrLen == 0 || addrLen > 270 || pos+addrLen+2 > n {
				return errWire
			}
			addr := string(plain[pos : pos+addrLen])
			pos += addrLen
			dataLen := int(be.Uint16(plain[pos:]))
			pos += 2
			if pos+dataLen > n {
				return errWire
			}
			data := plain[pos : pos+dataLen]
			pos += dataLen
			if err := fn(Frame{Type: kind, StreamID: sid, Addr: addr, Data: data}); err != nil {
				return err
			}
		case FrameStreamAccept:
			if pos+5 > n {
				return errWire
			}
			f := Frame{Type: kind, StreamID: be.Uint32(plain[pos:]), Status: plain[pos+4]}
			pos += 5
			if err := fn(f); err != nil {
				return err
			}
		case FrameStreamData:
			if pos+15 > n {
				return errWire
			}
			sid := be.Uint32(plain[pos:])
			flags := plain[pos+4]
			off := be.Uint64(plain[pos+5:])
			dlen := int(be.Uint16(plain[pos+13:]))
			pos += 15
			if pos+dlen > n {
				return errWire
			}
			data := plain[pos : pos+dlen]
			pos += dlen
			if err := fn(Frame{Type: kind, StreamID: sid, Flags: flags, Offset: off, Data: data}); err != nil {
				return err
			}
		case FrameStreamWindow:
			if pos+12 > n {
				return errWire
			}
			f := Frame{Type: kind, StreamID: be.Uint32(plain[pos:]), Offset: be.Uint64(plain[pos+4:])}
			pos += 12
			if err := fn(f); err != nil {
				return err
			}
		case FrameStreamReset:
			if pos+5 > n {
				return errWire
			}
			f := Frame{Type: kind, StreamID: be.Uint32(plain[pos:]), Status: plain[pos+4]}
			pos += 5
			if err := fn(f); err != nil {
				return err
			}
		case FrameAck:
			if pos+37 > n {
				return errWire
			}
			laneID := be.Uint32(plain[pos:])
			largest := be.Uint64(plain[pos+4:])
			cumAck := be.Uint64(plain[pos+12:])
			delayUS := be.Uint32(plain[pos+20:])
			rxMonoUS := be.Uint32(plain[pos+24:])
			bitmap := be.Uint64(plain[pos+28:])
			rc := int(plain[pos+36])
			pos += 37
			if rc > MaxAckRanges || pos+rc*4 > n {
				return errWire
			}
			for i := range rc {
				rangeBuf[i] = AckRange{
					Gap: be.Uint16(plain[pos:]),
					Len: be.Uint16(plain[pos+2:]),
				}
				pos += 4
			}
			if err := fn(Frame{
				Type:         kind,
				LaneID:       laneID,
				LargestAcked: largest,
				CumAcked:     cumAck,
				AckDelayUS:   delayUS,
				RxMonoUS:     rxMonoUS,
				AckBitmap:    bitmap,
				AckRanges:    rangeBuf[:rc],
			}); err != nil {
				return err
			}
		case FrameFecSource, FrameFastFecSource:
			if pos+6 > n {
				return errWire
			}
			symID := be.Uint32(plain[pos:])
			blen := int(be.Uint16(plain[pos+4:]))
			pos += 6
			if pos+blen > n {
				return errWire
			}
			body := plain[pos : pos+blen]
			pos += blen
			if err := fn(Frame{Type: kind, FecSymID: symID, FecBody: body}); err != nil {
				return err
			}
		case FrameFecRepair, FrameFastFecRepair:
			if pos+9 > n {
				return errWire
			}
			baseSym := be.Uint32(plain[pos:])
			winLen := plain[pos+4]
			seed := be.Uint16(plain[pos+5:])
			rlen := int(be.Uint16(plain[pos+7:]))
			pos += 9
			if pos+rlen > n || winLen == 0 || winLen > 32 {
				return errWire
			}
			body := plain[pos : pos+rlen]
			pos += rlen
			if err := fn(Frame{Type: kind, FecBase: baseSym, FecWinLen: winLen, FecSeed: seed, FecBody: body}); err != nil {
				return err
			}
		case FrameStripeSource:
			if pos+8 > n {
				return errWire
			}
			sid := be.Uint32(plain[pos:])
			idx := plain[pos+4]
			flags := plain[pos+5]
			blen := int(be.Uint16(plain[pos+6:]))
			pos += 8
			if pos+blen > n || idx >= StripeMaxK {
				return errWire
			}
			body := plain[pos : pos+blen]
			pos += blen
			if err := fn(Frame{Type: kind, StripeID: sid, StripeIdx: idx, StripeFlags: flags, FecBody: body}); err != nil {
				return err
			}
		case FrameStripeRepair:
			if pos+10 > n {
				return errWire
			}
			sid := be.Uint32(plain[pos:])
			cnt := plain[pos+4]
			flags := plain[pos+5]
			seed := be.Uint16(plain[pos+6:])
			rlen := int(be.Uint16(plain[pos+8:]))
			pos += 10
			if pos+rlen > n || (cnt == 0 && flags&StripeFlagSkip == 0) || cnt > StripeMaxK {
				return errWire
			}
			body := plain[pos : pos+rlen]
			pos += rlen
			if err := fn(Frame{Type: kind, StripeID: sid, StripeCount: cnt, StripeFlags: flags, FecSeed: seed, FecBody: body}); err != nil {
				return err
			}
		case FrameStripeAck:
			if pos+10 > n {
				return errWire
			}
			flags := plain[pos]
			cumDone := be.Uint32(plain[pos+1:])
			highest := be.Uint32(plain[pos+5:])
			nc := int(plain[pos+9])
			pos += 10
			if nc > StripeMaxNacks || pos+nc*5 > n {
				return errWire
			}
			for i := range nc {
				nackBuf[i] = StripeNack{
					StripeID: be.Uint32(plain[pos:]),
					Missing:  plain[pos+4],
				}
				pos += 5
			}
			if err := fn(Frame{
				Type:          kind,
				StripeFlags:   flags,
				StripeCumDone: cumDone,
				StripeHighest: highest,
				StripeNacks:   nackBuf[:nc],
			}); err != nil {
				return err
			}
		case FrameDatagram:
			if pos+6 > n {
				return errWire
			}
			fid := be.Uint32(plain[pos:])
			alen := int(be.Uint16(plain[pos+4:]))
			pos += 6
			if alen > 270 || pos+alen+2 > n {
				return errWire
			}
			addr := string(plain[pos : pos+alen])
			pos += alen
			dlen := int(be.Uint16(plain[pos:]))
			pos += 2
			if pos+dlen > n {
				return errWire
			}
			data := plain[pos : pos+dlen]
			pos += dlen
			if err := fn(Frame{Type: kind, StreamID: fid, Addr: addr, Data: data}); err != nil {
				return err
			}
		case FramePing, FramePong:
			if pos+10 > n {
				return errWire
			}
			tok := be.Uint64(plain[pos:])
			plen := int(be.Uint16(plain[pos+8:]))
			pos += 10
			if pos+plen > n {
				return errWire
			}
			pos += plen
			if err := fn(Frame{Type: kind, Token: tok, Offset: uint64(plen)}); err != nil {
				return err
			}
		case FrameLaneRetire:
			if pos+4 > n {
				return errWire
			}
			lid := be.Uint32(plain[pos:])
			pos += 4
			if err := fn(Frame{Type: kind, LaneID: lid}); err != nil {
				return err
			}
		case FrameFecAck, FrameFastFecAck:
			if pos+16 > n {
				return errWire
			}
			largest := be.Uint32(plain[pos:])
			cum := be.Uint32(plain[pos+4:])
			bm := be.Uint64(plain[pos+8:])
			pos += 16
			if err := fn(Frame{Type: kind, FecLargest: largest, FecCumSym: cum, FecBitmap: bm}); err != nil {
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
		default:
			return errWire
		}
	}
	return nil
}
