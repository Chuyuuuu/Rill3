//go:build arm64

#include "textflag.h"

// func gfMulAddNEON(dst, src, loTbl, hiTbl *byte, n int)
// Computes dst[i] ^= mul(coeff, src[i]) over GF(2^8) in 16-byte NEON vectors.
// Precondition: n > 0 and n % 16 == 0.
TEXT ·gfMulAddNEON(SB), NOSPLIT, $0-40
	MOVD	dst+0(FP), R0
	MOVD	src+8(FP), R1
	MOVD	loTbl+16(FP), R2
	MOVD	hiTbl+24(FP), R3
	MOVD	n+32(FP), R4

	VLD1	(R2), [V0.B16]        // V0 = lo nibble lookup table
	VLD1	(R3), [V1.B16]        // V1 = hi nibble lookup table
	VMOVI	$0x0f, V2.B16         // V2 = 0x0f nibble mask

loop:
	VLD1.P	16(R1), [V3.B16]      // V3 = src[0..15]
	VAND	V3.B16, V2.B16, V4.B16
	VUSHR	$4, V3.B16, V5.B16
	VTBL	V4.B16, [V0.B16], V6.B16
	VTBL	V5.B16, [V1.B16], V7.B16
	VEOR	V6.B16, V7.B16, V6.B16
	VLD1	(R0), [V8.B16]        // V8 = dst[0..15]
	VEOR	V8.B16, V6.B16, V8.B16
	VST1.P	[V8.B16], 16(R0)
	SUBS	$16, R4, R4
	BGT	loop
	RET

// func gfScaleNEON(dst, loTbl, hiTbl *byte, n int)
// Computes dst[i] = mul(coeff, dst[i]) over GF(2^8) in 16-byte NEON vectors.
// Precondition: n > 0 and n % 16 == 0.
TEXT ·gfScaleNEON(SB), NOSPLIT, $0-32
	MOVD	dst+0(FP), R0
	MOVD	loTbl+8(FP), R2
	MOVD	hiTbl+16(FP), R3
	MOVD	n+24(FP), R4

	VLD1	(R2), [V0.B16]
	VLD1	(R3), [V1.B16]
	VMOVI	$0x0f, V2.B16

scale_loop:
	VLD1	(R0), [V3.B16]
	VAND	V3.B16, V2.B16, V4.B16
	VUSHR	$4, V3.B16, V5.B16
	VTBL	V4.B16, [V0.B16], V6.B16
	VTBL	V5.B16, [V1.B16], V7.B16
	VEOR	V6.B16, V7.B16, V6.B16
	VST1.P	[V6.B16], 16(R0)
	SUBS	$16, R4, R4
	BGT	scale_loop
	RET
