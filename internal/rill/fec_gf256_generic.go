//go:build !arm64 && !amd64

package rill

import "encoding/binary"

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
	row := &gfMulTable[coeff]
	i := 0
	for ; i+4 <= n; i += 4 {
		dst[i] ^= row[src[i]]
		dst[i+1] ^= row[src[i+1]]
		dst[i+2] ^= row[src[i+2]]
		dst[i+3] ^= row[src[i+3]]
	}
	for ; i < n; i++ {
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
	if coeff == 1 {
		return
	}
	if coeff == 0 {
		clear(dst)
		return
	}
	row := &gfMulTable[coeff]
	i := 0
	n := len(dst)
	for ; i+4 <= n; i += 4 {
		dst[i] = row[dst[i]]
		dst[i+1] = row[dst[i+1]]
		dst[i+2] = row[dst[i+2]]
		dst[i+3] = row[dst[i+3]]
	}
	for ; i < n; i++ {
		dst[i] = row[dst[i]]
	}
}
