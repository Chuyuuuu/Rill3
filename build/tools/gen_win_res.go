//go:build ignore

// gen_win_res builds a multi-resolution Windows .ico file and a standards-compliant
// x86_64 PE/COFF .syso resource file (RT_ICON + RT_GROUP_ICON + DPI-aware RT_MANIFEST)
// with zero external tools required.
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"sort"
)

const (
	rtIcon      = 3
	rtGroupIcon = 14
	rtManifest  = 24
	langEnUS    = 0x0409

	imageFileMachineAMD64   = 0x8664
	imageRelAMD64Addr32NB   = 0x0003
	imageScnCntInitData     = 0x00000040
	imageScnMemRead         = 0x40000000
	imageSymClassStatic     = 3
)

const winManifestXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="3.0.0.0" processorArchitecture="amd64" name="Rill.Desktop" type="win32"/>
  <description>Rill/3 Desktop Proxy Client</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
`

type iconImage struct {
	size    int
	payload []byte // 32-bit BGRA DIB for <=64px, raw PNG for 256px
}

func pngToDIB32(pngBytes []byte) ([]byte, int, error) {
	img, err := png.Decode(bytes.NewReader(pngBytes))
	if err != nil {
		return nil, 0, err
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w != h {
		return nil, 0, fmt.Errorf("expected square icon, got %dx%d", w, h)
	}
	if w >= 256 {
		// Windows Vista+ supports raw PNG payloads for 256x256 icons.
		return pngBytes, w, nil
	}

	// Convert to standard 32-bit BGRA bottom-up DIB + 1-bpp AND mask for maximum Win32 compatibility.
	andStride := ((w + 31) / 32) * 4
	xorBytes := make([]byte, w*h*4)
	andBytes := make([]byte, andStride*h)

	nrgba := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			nrgba.Set(x, y, img.At(b.Min.X+x, b.Min.Y+y))
		}
	}

	for row := 0; row < h; row++ {
		srcY := h - 1 - row // bottom-up DIB
		for x := 0; x < w; x++ {
			off := srcY*nrgba.Stride + x*4
			r, g, bl, a := nrgba.Pix[off], nrgba.Pix[off+1], nrgba.Pix[off+2], nrgba.Pix[off+3]
			dst := (row*w + x) * 4
			xorBytes[dst+0] = bl
			xorBytes[dst+1] = g
			xorBytes[dst+2] = r
			xorBytes[dst+3] = a
			if a == 0 {
				andBytes[row*andStride+(x/8)] |= byte(1 << (7 - uint(x%8)))
			}
		}
	}

	var buf bytes.Buffer
	// BITMAPINFOHEADER (40 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(40))                       // biSize
	_ = binary.Write(&buf, binary.LittleEndian, int32(w))                         // biWidth
	_ = binary.Write(&buf, binary.LittleEndian, int32(h*2))                       // biHeight (XOR + AND)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))                        // biPlanes
	_ = binary.Write(&buf, binary.LittleEndian, uint16(32))                       // biBitCount
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))                        // biCompression (BI_RGB)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(xorBytes)+len(andBytes)))
	_ = binary.Write(&buf, binary.LittleEndian, int32(0))                         // biXPelsPerMeter
	_ = binary.Write(&buf, binary.LittleEndian, int32(0))                         // biYPelsPerMeter
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))                        // biClrUsed
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))                        // biClrImportant
	buf.Write(xorBytes)
	buf.Write(andBytes)
	return buf.Bytes(), w, nil
}

func buildICO(icons []iconImage) []byte {
	var buf bytes.Buffer
	// ICONDIR (6 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(icons)))

	dataOffset := uint32(6 + len(icons)*16)
	for _, ic := range icons {
		dim := byte(ic.size)
		if ic.size >= 256 {
			dim = 0
		}
		buf.WriteByte(dim)
		buf.WriteByte(dim)
		buf.WriteByte(0) // bColorCount
		buf.WriteByte(0) // bReserved
		_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(32))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(ic.payload)))
		_ = binary.Write(&buf, binary.LittleEndian, dataOffset)
		dataOffset += uint32(len(ic.payload))
	}
	for _, ic := range icons {
		buf.Write(ic.payload)
	}
	return buf.Bytes()
}

func buildGroupIconResource(icons []iconImage) []byte {
	var buf bytes.Buffer
	// GRPICONDIR (6 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(icons)))

	// GRPICONDIRENTRY (14 bytes each)
	for i, ic := range icons {
		dim := byte(ic.size)
		if ic.size >= 256 {
			dim = 0
		}
		buf.WriteByte(dim)
		buf.WriteByte(dim)
		buf.WriteByte(0)
		buf.WriteByte(0)
		_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(32))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(ic.payload)))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(i+1)) // RT_ICON ID
	}
	return buf.Bytes()
}

type resLeaf struct {
	resType uint32
	resID   uint32
	langID  uint32
	data    []byte
}

func buildRsrcSection(leaves []resLeaf) (rsrc []byte, relocOffsets []uint32) {
	// Organize into Type -> ID -> Lang sorted maps.
	typeMap := map[uint32]map[uint32][]resLeaf{}
	for _, l := range leaves {
		if typeMap[l.resType] == nil {
			typeMap[l.resType] = map[uint32][]resLeaf{}
		}
		typeMap[l.resType][l.resID] = append(typeMap[l.resType][l.resID], l)
	}

	var typeIDs []uint32
	for t := range typeMap {
		typeIDs = append(typeIDs, t)
	}
	sort.Slice(typeIDs, func(i, j int) bool { return typeIDs[i] < typeIDs[j] })

	// Compute exact directory layout sizes so offsets are known upfront.
	// IMAGE_RESOURCE_DIRECTORY = 16 bytes; IMAGE_RESOURCE_DIRECTORY_ENTRY = 8 bytes;
	// IMAGE_RESOURCE_DATA_ENTRY = 16 bytes.
	dirSize := func(n int) uint32 { return uint32(16 + n*8) }

	rootOffset := uint32(0)
	cursor := rootOffset + dirSize(len(typeIDs))

	typeDirOff := map[uint32]uint32{}
	idSorted := map[uint32][]uint32{}
	for _, t := range typeIDs {
		typeDirOff[t] = cursor
		var ids []uint32
		for id := range typeMap[t] {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		idSorted[t] = ids
		cursor += dirSize(len(ids))
	}

	type typeIDKey struct{ t, id uint32 }
	langDirOff := map[typeIDKey]uint32{}
	for _, t := range typeIDs {
		for _, id := range idSorted[t] {
			langDirOff[typeIDKey{t, id}] = cursor
			langs := typeMap[t][id]
			sort.Slice(langs, func(i, j int) bool { return langs[i].langID < langs[j].langID })
			typeMap[t][id] = langs
			cursor += dirSize(len(langs))
		}
	}

	type leafKey struct{ t, id, lang uint32 }
	dataEntryOff := map[leafKey]uint32{}
	for _, t := range typeIDs {
		for _, id := range idSorted[t] {
			for _, lf := range typeMap[t][id] {
				dataEntryOff[leafKey{t, id, lf.langID}] = cursor
				cursor += 16
			}
		}
	}
	// Align raw payload area to 8 bytes.
	for cursor%8 != 0 {
		cursor++
	}
	payloadOff := map[leafKey]uint32{}
	for _, t := range typeIDs {
		for _, id := range idSorted[t] {
			for _, lf := range typeMap[t][id] {
				payloadOff[leafKey{t, id, lf.langID}] = cursor
				cursor += uint32(len(lf.data))
				for cursor%4 != 0 {
					cursor++
				}
			}
		}
	}

	out := make([]byte, cursor)
	writeDir := func(off uint32, nIDs int) {
		binary.LittleEndian.PutUint16(out[off+12:], 0)
		binary.LittleEndian.PutUint16(out[off+14:], uint16(nIDs))
	}
	writeEntry := func(off uint32, id, val uint32) {
		binary.LittleEndian.PutUint32(out[off:], id)
		binary.LittleEndian.PutUint32(out[off+4:], val)
	}

	// Root directory (Level 1: Types)
	writeDir(rootOffset, len(typeIDs))
	for i, t := range typeIDs {
		writeEntry(rootOffset+16+uint32(i*8), t, 0x80000000|typeDirOff[t])
	}

	// Level 2: IDs
	for _, t := range typeIDs {
		dOff := typeDirOff[t]
		ids := idSorted[t]
		writeDir(dOff, len(ids))
		for i, id := range ids {
			writeEntry(dOff+16+uint32(i*8), id, 0x80000000|langDirOff[typeIDKey{t, id}])
		}
	}

	// Level 3: Languages -> Data Entries
	for _, t := range typeIDs {
		for _, id := range idSorted[t] {
			lOff := langDirOff[typeIDKey{t, id}]
			langs := typeMap[t][id]
			writeDir(lOff, len(langs))
			for i, lf := range langs {
				deOff := dataEntryOff[leafKey{t, id, lf.langID}]
				writeEntry(lOff+16+uint32(i*8), lf.langID, deOff)

				pOff := payloadOff[leafKey{t, id, lf.langID}]
				binary.LittleEndian.PutUint32(out[deOff+0:], pOff)
				binary.LittleEndian.PutUint32(out[deOff+4:], uint32(len(lf.data)))
				binary.LittleEndian.PutUint32(out[deOff+8:], 0)
				binary.LittleEndian.PutUint32(out[deOff+12:], 0)
				relocOffsets = append(relocOffsets, deOff)

				copy(out[pOff:], lf.data)
			}
		}
	}

	return out, relocOffsets
}

func buildCOFFAMD64(rsrc []byte, relocOffsets []uint32) []byte {
	const (
		coffHdrSize = 20
		secHdrSize  = 40
		relocSize   = 10
	)
	rawOff := uint32(coffHdrSize + secHdrSize)
	relocOff := rawOff + uint32(len(rsrc))
	symOff := relocOff + uint32(len(relocOffsets)*relocSize)

	var buf bytes.Buffer
	// IMAGE_FILE_HEADER (20 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(imageFileMachineAMD64))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1)) // NumberOfSections
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // TimeDateStamp
	_ = binary.Write(&buf, binary.LittleEndian, symOff)    // PointerToSymbolTable
	_ = binary.Write(&buf, binary.LittleEndian, uint32(1)) // NumberOfSymbols
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0)) // SizeOfOptionalHeader
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0)) // Characteristics

	// IMAGE_SECTION_HEADER (40 bytes)
	var name [8]byte
	copy(name[:], ".rsrc")
	buf.Write(name[:])
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))                  // VirtualSize
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))                  // VirtualAddress
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(rsrc)))          // SizeOfRawData
	_ = binary.Write(&buf, binary.LittleEndian, rawOff)                     // PointerToRawData
	_ = binary.Write(&buf, binary.LittleEndian, relocOff)                   // PointerToRelocations
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))                  // PointerToLinenumbers
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(relocOffsets)))  // NumberOfRelocations
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))                  // NumberOfLinenumbers
	_ = binary.Write(&buf, binary.LittleEndian, uint32(imageScnCntInitData|imageScnMemRead))

	// Section raw data
	buf.Write(rsrc)

	// Relocations (10 bytes each)
	for _, off := range relocOffsets {
		_ = binary.Write(&buf, binary.LittleEndian, off)
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // SymbolTableIndex (.rsrc)
		_ = binary.Write(&buf, binary.LittleEndian, uint16(imageRelAMD64Addr32NB))
	}

	// Symbol table (18 bytes: ".rsrc")
	buf.Write(name[:])
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // Value
	_ = binary.Write(&buf, binary.LittleEndian, int16(1))  // SectionNumber (1-based)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0)) // Type
	buf.WriteByte(imageSymClassStatic)                     // StorageClass
	buf.WriteByte(0)                                       // NumberOfAuxSymbols

	// String table (empty -> length 4)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(4))

	return buf.Bytes()
}

func main() {
	pngDir := flag.String("png-dir", "", "directory containing icon_{16,24,32,48,64,256}.png")
	icoOut := flag.String("ico-out", "", "output .ico path")
	sysoOut := flag.String("syso-out", "", "output amd64 .syso path")
	flag.Parse()

	if *pngDir == "" || *icoOut == "" || *sysoOut == "" {
		fmt.Fprintln(os.Stderr, "usage: gen_win_res -png-dir <dir> -ico-out <favicon.ico> -syso-out <rsrc_windows_amd64.syso>")
		os.Exit(1)
	}

	sizes := []int{16, 24, 32, 48, 64, 256}
	var icons []iconImage
	for _, sz := range sizes {
		p := filepath.Join(*pngDir, fmt.Sprintf("icon_%d.png", sz))
		raw, err := os.ReadFile(p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read %s: %v\n", p, err)
			os.Exit(1)
		}
		payload, w, err := pngToDIB32(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "convert %s: %v\n", p, err)
			os.Exit(1)
		}
		icons = append(icons, iconImage{size: w, payload: payload})
	}

	icoBytes := buildICO(icons)
	if err := os.WriteFile(*icoOut, icoBytes, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", *icoOut, err)
		os.Exit(1)
	}

	var leaves []resLeaf
	for i, ic := range icons {
		leaves = append(leaves, resLeaf{
			resType: rtIcon,
			resID:   uint32(i + 1),
			langID:  langEnUS,
			data:    ic.payload,
		})
	}
	leaves = append(leaves, resLeaf{
		resType: rtGroupIcon,
		resID:   1,
		langID:  langEnUS,
		data:    buildGroupIconResource(icons),
	})
	leaves = append(leaves, resLeaf{
		resType: rtManifest,
		resID:   1,
		langID:  langEnUS,
		data:    []byte(winManifestXML),
	})

	rsrc, relocs := buildRsrcSection(leaves)
	coff := buildCOFFAMD64(rsrc, relocs)
	if err := os.WriteFile(*sysoOut, coff, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", *sysoOut, err)
		os.Exit(1)
	}
	fmt.Printf("Generated %s (%d bytes) and %s (%d bytes, %d icons + manifest)\n",
		*icoOut, len(icoBytes), *sysoOut, len(coff), len(icons))
}
