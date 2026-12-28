//go:build arm64

package rill

import "encoding/binary"

//go:noescape
func gfMulAddNEON(dst, src, loTbl, hiTbl *byte, n int)

//go:noescape
func gfScaleNEON(dst, loTbl, hiTbl *byte, n int)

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
	if n >= 16 {
		n16 := n &^ 15
		gfMulAddNEON(&dst[0], &src[0], &gfLoTable[coeff][0], &gfHiTable[coeff][0], n16)
		if n16 == n {
			return
		}
		dst = dst[n16:]
		src = src[n16:]
	}
	row := &gfMulTable[coeff]
	for i := range src {
		dst[i] ^= row[src[i]]
	}
}

func gfMulAdd2Kernel(dst0, dst1, src []byte, c0, c1 byte) {
	gfMulAddKernel(dst0, src, c0)
	gfMulAddKernel(dst1, src, c1)
}

func gfMulAdd4Kernel(dst0, dst1, dst2, dst3, src []byte, c0, c1, c2, c3 byte) {
	gfMulAddKernel(dst0, src, c0)
	gfMulAddKernel(dst1, src, c1)
	gfMulAddKernel(dst2, src, c2)
	gfMulAddKernel(dst3, src, c3)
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
	if n >= 16 {
		n16 := n &^ 15
		gfScaleNEON(&dst[0], &gfLoTable[coeff][0], &gfHiTable[coeff][0], n16)
		if n16 == n {
			return
		}
		dst = dst[n16:]
	}
	row := &gfMulTable[coeff]
	for i := range dst {
		dst[i] = row[dst[i]]
	}
}
