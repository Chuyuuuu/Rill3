//go:build amd64

package rill

import (
	"encoding/binary"

	"github.com/klauspost/cpuid/v2"
)

var (
	hasAVX2  = cpuid.CPU.Supports(cpuid.AVX2)
	hasSSSE3 = cpuid.CPU.Supports(cpuid.SSSE3)
)

//go:noescape
func gfMulAddAVX2(dst, src, loTbl, hiTbl *byte, n int)

type gf4Params struct {
	dst [4]*byte
	lo  [4]*byte
	hi  [4]*byte
}

//go:noescape
func gfMulAdd2AVX2(dst0, dst1, src, lo0, hi0, lo1, hi1 *byte, n int)

//go:noescape
func gfMulAdd4AVX2(p *gf4Params, src *byte, n int)

//go:noescape
func gfScaleAVX2(dst, loTbl, hiTbl *byte, n int)

//go:noescape
func gfMulAddSSSE3(dst, src, loTbl, hiTbl *byte, n int)

//go:noescape
func gfScaleSSSE3(dst, loTbl, hiTbl *byte, n int)

func gfMulAddKernel(dst, src []byte, coeff byte) {
	n := len(src)
	if n == 0 || coeff == 0 {
		return
	}
	if coeff == 1 {
		i := 0
		for ; i+8 <= n; i += 8 {
			d := binary.NativeEndian.Uint64(dst[i:])
			s := binary.NativeEndian.Uint64(src[i:])
			binary.NativeEndian.PutUint64(dst[i:], d^s)
		}
		for ; i < n; i++ {
			dst[i] ^= src[i]
		}
		return
	}
	if hasAVX2 && n >= 32 {
		n32 := n &^ 31
		gfMulAddAVX2(&dst[0], &src[0], &gfLoTable[coeff][0], &gfHiTable[coeff][0], n32)
		dst = dst[n32:]
		src = src[n32:]
		n = len(src)
	}
	if hasSSSE3 && n >= 16 {
		n16 := n &^ 15
		gfMulAddSSSE3(&dst[0], &src[0], &gfLoTable[coeff][0], &gfHiTable[coeff][0], n16)
		dst = dst[n16:]
		src = src[n16:]
	}
	row := &gfMulTable[coeff]
	for i := range src {
		dst[i] ^= row[src[i]]
	}
}

func gfMulAdd2Kernel(dst0, dst1, src []byte, c0, c1 byte) {
	n := len(src)
	if n == 0 {
		return
	}
	if hasAVX2 && n >= 32 && c0 > 1 && c1 > 1 {
		n32 := n &^ 31
		gfMulAdd2AVX2(&dst0[0], &dst1[0], &src[0],
			&gfLoTable[c0][0], &gfHiTable[c0][0],
			&gfLoTable[c1][0], &gfHiTable[c1][0], n32)
		if n32 == n {
			return
		}
		dst0, dst1, src = dst0[n32:], dst1[n32:], src[n32:]
	}
	gfMulAddKernel(dst0, src, c0)
	gfMulAddKernel(dst1, src, c1)
}

func gfMulAdd4Kernel(dst0, dst1, dst2, dst3, src []byte, c0, c1, c2, c3 byte) {
	n := len(src)
	if n == 0 {
		return
	}
	if hasAVX2 && n >= 32 && c0 > 1 && c1 > 1 && c2 > 1 && c3 > 1 {
		n32 := n &^ 31
		p := gf4Params{
			dst: [4]*byte{&dst0[0], &dst1[0], &dst2[0], &dst3[0]},
			lo:  [4]*byte{&gfLoTable[c0][0], &gfLoTable[c1][0], &gfLoTable[c2][0], &gfLoTable[c3][0]},
			hi:  [4]*byte{&gfHiTable[c0][0], &gfHiTable[c1][0], &gfHiTable[c2][0], &gfHiTable[c3][0]},
		}
		gfMulAdd4AVX2(&p, &src[0], n32)
		if n32 == n {
			return
		}
		dst0, dst1, dst2, dst3, src = dst0[n32:], dst1[n32:], dst2[n32:], dst3[n32:], src[n32:]
	}
	gfMulAdd2Kernel(dst0, dst1, src, c0, c1)
	gfMulAdd2Kernel(dst2, dst3, src, c2, c3)
}

func gfScaleKernel(dst []byte, coeff byte) {
	n := len(dst)
	if n == 0 || coeff == 1 {
		return
	}
	if coeff == 0 {
		clear(dst)
		return
	}
	if hasAVX2 && n >= 32 {
		n32 := n &^ 31
		gfScaleAVX2(&dst[0], &gfLoTable[coeff][0], &gfHiTable[coeff][0], n32)
		dst = dst[n32:]
		n = len(dst)
	}
	if hasSSSE3 && n >= 16 {
		n16 := n &^ 15
		gfScaleSSSE3(&dst[0], &gfLoTable[coeff][0], &gfHiTable[coeff][0], n16)
		dst = dst[n16:]
	}
	row := &gfMulTable[coeff]
	for i := range dst {
		dst[i] = row[dst[i]]
	}
}
