package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"log"
	"math"
	"os"
)

// Pure-Go Windows x64 COFF .rsrc (.syso) generator embedding:
//   - RT_ICON (3) & RT_GROUP_ICON (14): crisp 256x256 PNG-in-ICO app icon
//   - RT_MANIFEST (24): UAC requireAdministrator + PerMonitorV2 DPI + Win10/11 compatibility
//
// Zero external tools (windres/rsrc) required.

const appManifestXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <assemblyIdentity version="1.0.0.0" processorArchitecture="amd64" name="MemScope.WindowsMemoryTool" type="win32"/>
  <description>MemScope - Windows Memory Diagnostic and Process Manager</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
      <supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}"/>
      <supportedOS Id="{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}"/>
    </application>
  </compatibility>
  <asmv3:application>
    <asmv3:windowsSettings>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
    </asmv3:windowsSettings>
  </asmv3:application>
</assembly>
`

type resItem struct {
	resType uint32
	resID   uint32
	langID  uint32
	data    []byte
}

func main() {
	outPath := flag.String("o", "cmd/memscope/resource_windows_amd64.syso", "Output COFF .syso file path")
	flag.Parse()

	iconPNG := renderAppIconPNG(256)
	groupIcon := buildGroupIconDir(iconPNG, 1)

	// Must be sorted ascending by resType!
	items := []resItem{
		{resType: 3, resID: 1, langID: 1033, data: iconPNG},          // RT_ICON
		{resType: 14, resID: 1, langID: 1033, data: groupIcon},       // RT_GROUP_ICON
		{resType: 24, resID: 1, langID: 1033, data: []byte(appManifestXML)}, // RT_MANIFEST
	}

	syso := buildCOFFRsrcAMD64(items)
	if err := os.WriteFile(*outPath, syso, 0644); err != nil {
		log.Fatalf("Failed writing %s: %v", *outPath, err)
	}
	fmt.Printf("Generated %s (%d bytes, icon=%d bytes, manifest=%d bytes)\n",
		*outPath, len(syso), len(iconPNG), len(appManifestXML))
}

func buildGroupIconDir(pngData []byte, iconID uint16) []byte {
	var b bytes.Buffer
	// GRPICONDIR (6 bytes)
	binary.Write(&b, binary.LittleEndian, uint16(0)) // idReserved
	binary.Write(&b, binary.LittleEndian, uint16(1)) // idType = 1 (Icon)
	binary.Write(&b, binary.LittleEndian, uint16(1)) // idCount = 1
	// GRPICONDIRENTRY (14 bytes)
	b.WriteByte(0)                                          // Width (0 = 256)
	b.WriteByte(0)                                          // Height (0 = 256)
	b.WriteByte(0)                                          // ColorCount
	b.WriteByte(0)                                          // Reserved
	binary.Write(&b, binary.LittleEndian, uint16(1))        // Planes
	binary.Write(&b, binary.LittleEndian, uint16(32))       // BitCount
	binary.Write(&b, binary.LittleEndian, uint32(len(pngData))) // BytesInRes
	binary.Write(&b, binary.LittleEndian, iconID)           // nID
	return b.Bytes()
}

// buildCOFFRsrcAMD64 emits a valid Windows x64 COFF object file containing a .rsrc section.
func buildCOFFRsrcAMD64(items []resItem) []byte {
	// Layout of .rsrc section:
	//   Root Directory (16 + 8*N)
	//   For each item i:
	//     Name/ID Directory (16 + 8*1 = 24 bytes)
	//     Lang Directory (16 + 8*1 = 24 bytes)
	//   Data Entries (16 bytes * N) -> each OffsetToData gets an IMAGE_REL_AMD64_ADDR32NB relocation!
	//   Aligned Payload Data blocks
	n := len(items)
	rootDirSize := 16 + 8*n
	subDirsStart := rootDirSize
	perItemSubDirSize := 24 + 24 // ID dir + Lang dir
	dataEntriesStart := subDirsStart + n*perItemSubDirSize
	payloadStart := align4(dataEntriesStart + n*16)

	var rsrc bytes.Buffer
	writeDirHeader := func(idCount uint16) {
		binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // Characteristics
		binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // TimeDateStamp
		binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // MajorVersion
		binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // MinorVersion
		binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // NumberOfNamedEntries
		binary.Write(&rsrc, binary.LittleEndian, idCount)   // NumberOfIdEntries
	}

	// 1. Root Directory (Types)
	writeDirHeader(uint16(n))
	for i, it := range items {
		idDirOff := uint32(subDirsStart + i*perItemSubDirSize)
		binary.Write(&rsrc, binary.LittleEndian, it.resType)
		binary.Write(&rsrc, binary.LittleEndian, idDirOff|0x80000000) // subdir flag
	}

	// 2. Per-item ID Directory & Lang Directory
	for i, it := range items {
		langDirOff := uint32(subDirsStart + i*perItemSubDirSize + 24)
		dataEntryOff := uint32(dataEntriesStart + i*16)

		// ID Dir
		writeDirHeader(1)
		binary.Write(&rsrc, binary.LittleEndian, it.resID)
		binary.Write(&rsrc, binary.LittleEndian, langDirOff|0x80000000)

		// Lang Dir
		writeDirHeader(1)
		binary.Write(&rsrc, binary.LittleEndian, it.langID)
		binary.Write(&rsrc, binary.LittleEndian, dataEntryOff) // leaf (no high bit)
	}

	// 3. Data Entries + track relocations & payload offsets
	type reloc struct {
		vaddr uint32
	}
	relocs := make([]reloc, 0, n)
	payloadOffsets := make([]uint32, n)
	curPayload := payloadStart
	for i, it := range items {
		payloadOffsets[i] = uint32(curPayload)
		curPayload = align4(curPayload + len(it.data))
	}

	for i, it := range items {
		relocs = append(relocs, reloc{vaddr: uint32(rsrc.Len())})
		binary.Write(&rsrc, binary.LittleEndian, payloadOffsets[i]) // OffsetToData (relocated via ADDR32NB)
		binary.Write(&rsrc, binary.LittleEndian, uint32(len(it.data)))
		binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // CodePage
		binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // Reserved
	}

	// Pad to payloadStart
	for rsrc.Len() < payloadStart {
		rsrc.WriteByte(0)
	}

	// 4. Payloads
	for _, it := range items {
		rsrc.Write(it.data)
		for rsrc.Len()%4 != 0 {
			rsrc.WriteByte(0)
		}
	}

	rsrcBytes := rsrc.Bytes()

	// Build full COFF file
	const (
		coffHeaderSize    = 20
		sectionHeaderSize = 40
		relocSize         = 10
	)
	rawDataPtr := uint32(coffHeaderSize + sectionHeaderSize)
	relocPtr := rawDataPtr + uint32(len(rsrcBytes))
	symTabPtr := relocPtr + uint32(len(relocs)*relocSize)

	var coff bytes.Buffer

	// COFF File Header (20 bytes)
	binary.Write(&coff, binary.LittleEndian, uint16(0x8664)) // IMAGE_FILE_MACHINE_AMD64
	binary.Write(&coff, binary.LittleEndian, uint16(1))      // NumberOfSections
	binary.Write(&coff, binary.LittleEndian, uint32(0))      // TimeDateStamp
	binary.Write(&coff, binary.LittleEndian, symTabPtr)      // PointerToSymbolTable
	binary.Write(&coff, binary.LittleEndian, uint32(1))      // NumberOfSymbols
	binary.Write(&coff, binary.LittleEndian, uint16(0))      // SizeOfOptionalHeader
	binary.Write(&coff, binary.LittleEndian, uint16(0))      // Characteristics

	// Section Header ".rsrc" (40 bytes)
	coff.Write([]byte{'.', 'r', 's', 'r', 'c', 0, 0, 0})
	binary.Write(&coff, binary.LittleEndian, uint32(0))                 // VirtualSize
	binary.Write(&coff, binary.LittleEndian, uint32(0))                 // VirtualAddress
	binary.Write(&coff, binary.LittleEndian, uint32(len(rsrcBytes)))    // SizeOfRawData
	binary.Write(&coff, binary.LittleEndian, rawDataPtr)                // PointerToRawData
	binary.Write(&coff, binary.LittleEndian, relocPtr)                  // PointerToRelocations
	binary.Write(&coff, binary.LittleEndian, uint32(0))                 // PointerToLinenumbers
	binary.Write(&coff, binary.LittleEndian, uint16(len(relocs)))       // NumberOfRelocations
	binary.Write(&coff, binary.LittleEndian, uint16(0))                 // NumberOfLinenumbers
	binary.Write(&coff, binary.LittleEndian, uint32(0x40000040))        // INITIALIZED_DATA | MEM_READ

	// Section Data
	coff.Write(rsrcBytes)

	// Relocations (IMAGE_REL_AMD64_ADDR32NB = 0x0003)
	for _, r := range relocs {
		binary.Write(&coff, binary.LittleEndian, r.vaddr)
		binary.Write(&coff, binary.LittleEndian, uint32(0)) // Symbol index 0 (.rsrc)
		binary.Write(&coff, binary.LittleEndian, uint16(0x0003))
	}

	// Symbol Table (18 bytes): .rsrc static section symbol
	coff.Write([]byte{'.', 'r', 's', 'r', 'c', 0, 0, 0})
	binary.Write(&coff, binary.LittleEndian, uint32(0)) // Value
	binary.Write(&coff, binary.LittleEndian, int16(1))  // SectionNumber (1-based)
	binary.Write(&coff, binary.LittleEndian, uint16(0)) // Type
	coff.WriteByte(3)                                   // IMAGE_SYM_CLASS_STATIC
	coff.WriteByte(0)                                   // NumberOfAuxSymbols

	// Empty String Table (4 bytes)
	binary.Write(&coff, binary.LittleEndian, uint32(4))

	return coff.Bytes()
}

func align4(n int) int {
	return (n + 3) &^ 3
}

// renderAppIconPNG draws a crisp 256x256 cobalt rounded icon with a clean memory chip pulse emblem.
func renderAppIconPNG(size int) []byte {
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	radius := float64(size) * 0.22
	margin := float64(size) * 0.06
	w := float64(size) - 2*margin

	// 1. Rounded square background with subtle cobalt gradient
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			fx, fy := float64(x)+0.5, float64(y)+0.5
			d := sdRoundedBox(fx-float64(size)/2, fy-float64(size)/2, w/2, w/2, radius)
			if d < 1.0 {
				alpha := clamp01(0.5 - d)
				t := float64(y) / float64(size)
				r := uint8(29 + t*16)
				g := uint8(78 + t*42)
				b := uint8(216 + t*24)
				img.SetRGBA(x, y, color.RGBA{R: r, G: g, B: b, A: uint8(alpha * 255)})
			}
		}
	}

	// 2. White microchip outline & pins
	white := color.RGBA{255, 255, 255, 255}
	drawStrokeRect := func(x0, y0, x1, y1, stroke int) {
		for y := y0; y <= y1; y++ {
			for x := x0; x <= x1; x++ {
				if x-x0 < stroke || x1-x < stroke || y-y0 < stroke || y1-y < stroke {
					img.SetRGBA(x, y, white)
				}
			}
		}
	}
	fillRect := func(x0, y0, x1, y1 int) {
		for y := y0; y <= y1; y++ {
			for x := x0; x <= x1; x++ {
				img.SetRGBA(x, y, white)
			}
		}
	}

	// Chip body
	drawStrokeRect(62, 70, 194, 186, 12)
	// Top & bottom memory pins
	for _, px := range []int{90, 124, 158} {
		fillRect(px, 44, px+10, 70)
		fillRect(px, 186, px+10, 212)
	}
	// Pulse line inside chip
	pts := [][2]float64{
		{84, 128}, {106, 128}, {118, 96}, {136, 160}, {150, 128}, {172, 128},
	}
	for i := 0; i < len(pts)-1; i++ {
		drawThickLine(img, pts[i][0], pts[i][1], pts[i+1][0], pts[i+1][1], 6.5, white)
	}

	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

func sdRoundedBox(px, py, bx, by, r float64) float64 {
	qx := math.Abs(px) - bx + r
	qy := math.Abs(py) - by + r
	return math.Hypot(math.Max(qx, 0), math.Max(qy, 0)) + math.Min(math.Max(qx, qy), 0) - r
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func drawThickLine(img *image.RGBA, x0, y0, x1, y1, radius float64, c color.RGBA) {
	dx, dy := x1-x0, y1-y0
	l2 := dx*dx + dy*dy
	minX := int(math.Floor(math.Min(x0, x1) - radius - 2))
	maxX := int(math.Ceil(math.Max(x0, x1) + radius + 2))
	minY := int(math.Floor(math.Min(y0, y1) - radius - 2))
	maxY := int(math.Ceil(math.Max(y0, y1) + radius + 2))
	for y := minY; y <= maxY; y++ {
		for x := minX; x <= maxX; x++ {
			t := 0.0
			if l2 > 0 {
				t = clamp01(((float64(x)-x0)*dx + (float64(y)-y0)*dy) / l2)
			}
			px := x0 + t*dx
			py := y0 + t*dy
			dist := math.Hypot(float64(x)-px, float64(y)-py)
			if dist <= radius {
				img.SetRGBA(x, y, c)
			}
		}
	}
}
