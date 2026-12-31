package main

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestBuildCOFFRsrcAMD64(t *testing.T) {
	iconPNG := renderAppIconPNG(256)
	if len(iconPNG) < 200 || !bytes.HasPrefix(iconPNG, []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("expected valid PNG icon payload, got %d bytes", len(iconPNG))
	}
	groupIcon := buildGroupIconDir(iconPNG, 1)
	if len(groupIcon) != 20 {
		t.Fatalf("expected 20-byte GRPICONDIR+ENTRY, got %d", len(groupIcon))
	}

	syso := buildCOFFRsrcAMD64([]resItem{
		{resType: 3, resID: 1, langID: 1033, data: iconPNG},
		{resType: 14, resID: 1, langID: 1033, data: groupIcon},
		{resType: 24, resID: 1, langID: 1033, data: []byte(appManifestXML)},
	})

	// Verify COFF AMD64 machine header
	if got := binary.LittleEndian.Uint16(syso[0:2]); got != 0x8664 {
		t.Fatalf("expected AMD64 COFF machine 0x8664, got 0x%X", got)
	}
	if !strings.Contains(string(syso), `level="requireAdministrator"`) {
		t.Fatalf("expected requireAdministrator UAC manifest inside COFF .rsrc")
	}
	if !strings.Contains(string(syso), `PerMonitorV2`) {
		t.Fatalf("expected PerMonitorV2 DPI awareness inside COFF .rsrc")
	}
}
