//go:build !ttyonly && !macosbundle

package gui

import _ "embed"

//go:embed assets/rill-256.png
var embeddedRillIconPNG []byte

//go:embed assets/fonts/GoogleSans-VF.ttf.gz
var embeddedGoogleSansVFGZ []byte

//go:embed assets/fonts/GoogleSansCode-VF.ttf.gz
var embeddedGoogleSansCodeVFGZ []byte

//go:embed assets/fonts/NotoSansSC-VF.ttf.gz
var embeddedNotoSansSCVFGZ []byte

func loadBundledIconPNG() []byte {
	return embeddedRillIconPNG
}

func loadBundledFontGZ(name string) []byte {
	switch name {
	case "GoogleSans-VF.ttf.gz":
		return embeddedGoogleSansVFGZ
	case "GoogleSansCode-VF.ttf.gz":
		return embeddedGoogleSansCodeVFGZ
	case "NotoSansSC-VF.ttf.gz":
		return embeddedNotoSansSCVFGZ
	default:
		return nil
	}
}
