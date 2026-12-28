//go:build arm64 && linux

package rill

import (
	_ "unsafe"

	"github.com/klauspost/cpuid/v2"
	mtls "github.com/metacubex/tls"
)

// github.com/metacubex/cpu@v0.1.0 copies stdlib internal/cpu's `//go:linkname HWCap`
// variable, which is only populated by the Go runtime for internal/cpu, leaving
// metacubex/cpu.ARM64.HasAES == false on Linux ARM64 even on AES+PMULL hardware.
// When real ARMv8 AES+PMULL hardware is present (verified via klauspost/cpuid/v2),
// restore TLS_AES_128_GCM_SHA256 priority so quic-go uses hardware AES-GCM instead
// of generic software Poly1305.
//
//go:linkname metacubexDefaultCipherSuitesTLS13NoAES github.com/metacubex/tls.defaultCipherSuitesTLS13NoAES
var metacubexDefaultCipherSuitesTLS13NoAES []uint16

func init() {
	if cpuid.CPU.Supports(cpuid.AESARM, cpuid.PMULL) {
		metacubexDefaultCipherSuitesTLS13NoAES = []uint16{
			mtls.TLS_AES_128_GCM_SHA256,
			mtls.TLS_AES_256_GCM_SHA384,
			mtls.TLS_CHACHA20_POLY1305_SHA256,
		}
	}
}
