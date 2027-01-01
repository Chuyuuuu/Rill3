//go:build linux || darwin

package gui

import (
	"slices"
	"testing"
)

func TestBuildDaemonArgsMultihome(t *testing.T) {
	args := buildDaemonArgs("/tmp/nodes.json", "mesh", AppSettings{
		Listen:          "127.0.0.1:18780",
		Mode:            "all",
		AllowLAN:        true,
		SocksOnly:       true,
		Multihome:       true,
		Interfaces:      []string{"en0", "en7"},
		MihomoCompanion: true,
		MihomoSubAddr:   "127.0.0.1:18791",
	})
	for _, want := range []string{"-daemon", "-multihome", "-interfaces", "en0,en7", "-mihomo"} {
		if !slices.Contains(args, want) {
			t.Fatalf("buildDaemonArgs missing %q in %v", want, args)
		}
	}
}
