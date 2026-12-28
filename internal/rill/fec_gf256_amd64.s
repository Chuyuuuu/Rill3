//go:build amd64

#include "textflag.h"

DATA gfMask0F<>+0(SB)/8, $0x0f0f0f0f0f0f0f0f
DATA gfMask0F<>+8(SB)/8, $0x0f0f0f0f0f0f0f0f
GLOBL gfMask0F<>(SB), RODATA|NOPTR, $16

// func gfMulAddAVX2(dst, src, loTbl, hiTbl *byte, n int)
// Computes dst[i] ^= mul(coeff, src[i]) in 64-byte (2x unrolled) + 32-byte AVX2 vectors (n % 32 == 0).
TEXT ·gfMulAddAVX2(SB), NOSPLIT, $0-40
	MOVQ	dst+0(FP), DI
	MOVQ	src+8(FP), SI
	MOVQ	loTbl+16(FP), DX
	MOVQ	hiTbl+24(FP), CX
	MOVQ	n+32(FP), R8

	VBROADCASTI128	(DX), Y0              // Y0 = lo table (16B duplicated)
	VBROADCASTI128	(CX), Y1              // Y1 = hi table (16B duplicated)
	VBROADCASTI128	gfMask0F<>(SB), Y2    // Y2 = 0x0f mask

	CMPQ	R8, $64
	JL	avx2_32

avx2_64_loop:
	VMOVDQU	(SI), Y3
	VMOVDQU	32(SI), Y9
	VPAND	Y2, Y3, Y4
	VPAND	Y2, Y9, Y10
	VPSRLW	$4, Y3, Y5
	VPSRLW	$4, Y9, Y11
	VPAND	Y2, Y5, Y5
	VPAND	Y2, Y11, Y11
	VPSHUFB	Y4, Y0, Y6
	VPSHUFB	Y10, Y0, Y12
	VPSHUFB	Y5, Y1, Y7
	VPSHUFB	Y11, Y1, Y13
	VPXOR	Y6, Y7, Y6
	VPXOR	Y12, Y13, Y12
	VMOVDQU	(DI), Y8
	VMOVDQU	32(DI), Y14
	VPXOR	Y8, Y6, Y8
	VPXOR	Y14, Y12, Y14
	VMOVDQU	Y8, (DI)
	VMOVDQU	Y14, 32(DI)
	ADDQ	$64, SI
	ADDQ	$64, DI
	SUBQ	$64, R8
	CMPQ	R8, $64
	JGE	avx2_64_loop

avx2_32:
	CMPQ	R8, $32
	JL	avx2_done
	VMOVDQU	(SI), Y3
	VPAND	Y2, Y3, Y4
	VPSRLW	$4, Y3, Y5
	VPAND	Y2, Y5, Y5
	VPSHUFB	Y4, Y0, Y6
	VPSHUFB	Y5, Y1, Y7
	VPXOR	Y6, Y7, Y6
	VMOVDQU	(DI), Y8
	VPXOR	Y8, Y6, Y8
	VMOVDQU	Y8, (DI)

avx2_done:
	VZEROUPPER
	RET

// func gfMulAdd2AVX2(dst0, dst1, src, lo0, hi0, lo1, hi1 *byte, n int)
// Reads src ONCE and computes dst0 ^= c0*src and dst1 ^= c1*src in 32-byte AVX2 vectors (n % 32 == 0).
TEXT ·gfMulAdd2AVX2(SB), NOSPLIT, $0-64
	MOVQ	dst0+0(FP), DI
	MOVQ	dst1+8(FP), R9
	MOVQ	src+16(FP), SI
	MOVQ	lo0+24(FP), DX
	MOVQ	hi0+32(FP), CX
	MOVQ	lo1+40(FP), R10
	MOVQ	hi1+48(FP), R11
	MOVQ	n+56(FP), R8

	VBROADCASTI128	(DX), Y0
	VBROADCASTI128	(CX), Y1
	VBROADCASTI128	(R10), Y2
	VBROADCASTI128	(R11), Y3
	VBROADCASTI128	gfMask0F<>(SB), Y4

avx2_2way_loop:
	VMOVDQU	(SI), Y5                      // Y5 = src[0..31] (loaded once!)
	VPAND	Y4, Y5, Y6                    // Y6 = lo nibbles
	VPSRLW	$4, Y5, Y7
	VPAND	Y4, Y7, Y7                    // Y7 = hi nibbles

	VPSHUFB	Y6, Y0, Y8
	VPSHUFB	Y7, Y1, Y9
	VPXOR	Y8, Y9, Y8
	VMOVDQU	(DI), Y10
	VPXOR	Y10, Y8, Y10
	VMOVDQU	Y10, (DI)

	VPSHUFB	Y6, Y2, Y11
	VPSHUFB	Y7, Y3, Y12
	VPXOR	Y11, Y12, Y11
	VMOVDQU	(R9), Y13
	VPXOR	Y13, Y11, Y13
	VMOVDQU	Y13, (R9)

	ADDQ	$32, SI
	ADDQ	$32, DI
	ADDQ	$32, R9
	SUBQ	$32, R8
	JG	avx2_2way_loop
	VZEROUPPER
	RET

// func gfMulAdd4AVX2(p *gf4Params, src *byte, n int)
// Reads src ONCE and computes dst[0..3] ^= c[0..3]*src simultaneously in 32-byte AVX2 vectors (n % 32 == 0).
// gf4Params layout: dst[0..3] at +0..+24, lo[0..3] at +32..+56, hi[0..3] at +64..+88.
TEXT ·gfMulAdd4AVX2(SB), NOSPLIT, $0-24
	MOVQ	p+0(FP), DI
	MOVQ	src+8(FP), SI
	MOVQ	n+16(FP), R8

	MOVQ	0(DI), R9                     // dst0
	MOVQ	8(DI), R10                    // dst1
	MOVQ	16(DI), R11                   // dst2
	MOVQ	24(DI), R12                   // dst3

	MOVQ	32(DI), AX
	VBROADCASTI128	(AX), Y3              // lo0
	MOVQ	64(DI), AX
	VBROADCASTI128	(AX), Y4              // hi0
	MOVQ	40(DI), AX
	VBROADCASTI128	(AX), Y5              // lo1
	MOVQ	72(DI), AX
	VBROADCASTI128	(AX), Y6              // hi1
	MOVQ	48(DI), AX
	VBROADCASTI128	(AX), Y7              // lo2
	MOVQ	80(DI), AX
	VBROADCASTI128	(AX), Y8              // hi2
	MOVQ	56(DI), AX
	VBROADCASTI128	(AX), Y9              // lo3
	MOVQ	88(DI), AX
	VBROADCASTI128	(AX), Y10             // hi3

	VBROADCASTI128	gfMask0F<>(SB), Y0    // 0x0f mask

avx2_4way_loop:
	VMOVDQU	(SI), Y11                     // load src[0..31] ONCE for all 4 repairs!
	VPAND	Y0, Y11, Y1                   // Y1 = lo nibbles
	VPSRLW	$4, Y11, Y2
	VPAND	Y0, Y2, Y2                    // Y2 = hi nibbles

	VPSHUFB	Y1, Y3, Y11
	VPSHUFB	Y2, Y4, Y12
	VPXOR	Y11, Y12, Y11
	VMOVDQU	(R9), Y13
	VPXOR	Y13, Y11, Y13
	VMOVDQU	Y13, (R9)

	VPSHUFB	Y1, Y5, Y11
	VPSHUFB	Y2, Y6, Y12
	VPXOR	Y11, Y12, Y11
	VMOVDQU	(R10), Y13
	VPXOR	Y13, Y11, Y13
	VMOVDQU	Y13, (R10)

	VPSHUFB	Y1, Y7, Y11
	VPSHUFB	Y2, Y8, Y12
	VPXOR	Y11, Y12, Y11
	VMOVDQU	(R11), Y13
	VPXOR	Y13, Y11, Y13
	VMOVDQU	Y13, (R11)

	VPSHUFB	Y1, Y9, Y11
	VPSHUFB	Y2, Y10, Y12
	VPXOR	Y11, Y12, Y11
	VMOVDQU	(R12), Y13
	VPXOR	Y13, Y11, Y13
	VMOVDQU	Y13, (R12)

	ADDQ	$32, SI
	ADDQ	$32, R9
	ADDQ	$32, R10
	ADDQ	$32, R11
	ADDQ	$32, R12
	SUBQ	$32, R8
	JG	avx2_4way_loop
	VZEROUPPER
	RET

// func gfScaleAVX2(dst, loTbl, hiTbl *byte, n int)
// Computes dst[i] = mul(coeff, dst[i]) in 32-byte AVX2 vectors (n % 32 == 0).
TEXT ·gfScaleAVX2(SB), NOSPLIT, $0-32
	MOVQ	dst+0(FP), DI
	MOVQ	loTbl+8(FP), DX
	MOVQ	hiTbl+16(FP), CX
	MOVQ	n+24(FP), R8

	VBROADCASTI128	(DX), Y0
	VBROADCASTI128	(CX), Y1
	VBROADCASTI128	gfMask0F<>(SB), Y2

scale_avx2_loop:
	VMOVDQU	(DI), Y3
	VPAND	Y2, Y3, Y4
	VPSRLW	$4, Y3, Y5
	VPAND	Y2, Y5, Y5
	VPSHUFB	Y4, Y0, Y6
	VPSHUFB	Y5, Y1, Y7
	VPXOR	Y6, Y7, Y6
	VMOVDQU	Y6, (DI)
	ADDQ	$32, DI
	SUBQ	$32, R8
	JG	scale_avx2_loop
	VZEROUPPER
	RET

// func gfMulAddSSSE3(dst, src, loTbl, hiTbl *byte, n int)
// Computes dst[i] ^= mul(coeff, src[i]) in 16-byte SSSE3 vectors (n % 16 == 0).
TEXT ·gfMulAddSSSE3(SB), NOSPLIT, $0-40
	MOVQ	dst+0(FP), DI
	MOVQ	src+8(FP), SI
	MOVQ	loTbl+16(FP), DX
	MOVQ	hiTbl+24(FP), CX
	MOVQ	n+32(FP), R8

	MOVOU	(DX), X0                      // X0 = lo table
	MOVOU	(CX), X1                      // X1 = hi table
	MOVOU	gfMask0F<>(SB), X2            // X2 = 0x0f mask

ssse3_loop:
	MOVOU	(SI), X3
	MOVO	X3, X4
	PAND	X2, X4                        // X4 = lo nibbles
	PSRLW	$4, X3
	PAND	X2, X3                        // X3 = hi nibbles
	MOVO	X0, X5
	PSHUFB	X4, X5
	MOVO	X1, X6
	PSHUFB	X3, X6
	PXOR	X6, X5
	MOVOU	(DI), X7
	PXOR	X5, X7
	MOVOU	X7, (DI)
	ADDQ	$16, SI
	ADDQ	$16, DI
	SUBQ	$16, R8
	JG	ssse3_loop
	RET

// func gfScaleSSSE3(dst, loTbl, hiTbl *byte, n int)
// Computes dst[i] = mul(coeff, dst[i]) in 16-byte SSSE3 vectors (n % 16 == 0).
TEXT ·gfScaleSSSE3(SB), NOSPLIT, $0-32
	MOVQ	dst+0(FP), DI
	MOVQ	loTbl+8(FP), DX
	MOVQ	hiTbl+16(FP), CX
	MOVQ	n+24(FP), R8

	MOVOU	(DX), X0
	MOVOU	(CX), X1
	MOVOU	gfMask0F<>(SB), X2

scale_ssse3_loop:
	MOVOU	(DI), X3
	MOVO	X3, X4
	PAND	X2, X4
	PSRLW	$4, X3
	PAND	X2, X3
	MOVO	X0, X5
	PSHUFB	X4, X5
	MOVO	X1, X6
	PSHUFB	X3, X6
	PXOR	X6, X5
	MOVOU	X5, (DI)
	ADDQ	$16, DI
	SUBQ	$16, R8
	JG	scale_ssse3_loop
	RET
