package main

import (
	"encoding/binary"
	"fmt"
	"math"
	"strings"
)

type peSection struct {
	name        string
	virtualAddr uint32
	virtualSize uint32
	rawPtr      uint32
	rawSize     uint32
}

// analyzePE is deliberately conservative. A single suspicious trait is not a
// detection; callers require the configured score and at least two reasons.
func analyzePE(data []byte, truncated bool) (int, []string) {
	if len(data) < 0x40 || string(data[:2]) != "MZ" {
		return 0, nil
	}
	e_lfanew := int(binary.LittleEndian.Uint32(data[0x3c:0x40]))
	if e_lfanew < 0x40 || e_lfanew+24 > len(data) {
		return 15, []string{"invalid DOS header offset"}
	}
	if string(data[e_lfanew:e_lfanew+4]) != "PE\x00\x00" {
		return 15, []string{"missing PE signature"}
	}
	coff := e_lfanew + 4
	numSections := int(binary.LittleEndian.Uint16(data[coff+2 : coff+4]))
	optSize := int(binary.LittleEndian.Uint16(data[coff+16 : coff+18]))
	opt := coff + 20
	if opt+optSize > len(data) || optSize < 2 {
		return 20, []string{"truncated optional header"}
	}
	magic := binary.LittleEndian.Uint16(data[opt : opt+2])
	var entryRVA uint32
	switch magic {
	case 0x10b, 0x20b:
		if optSize < 20 {
			return 20, []string{"truncated optional header"}
		}
		entryRVA = binary.LittleEndian.Uint32(data[opt+16 : opt+20])
	default:
		return 20, []string{"unknown optional header magic"}
	}
	if numSections == 0 {
		return 35, []string{"PE has no sections"}
	}
	sectionTable := opt + optSize
	if sectionTable+numSections*40 > len(data) {
		return 25, []string{"truncated section table"}
	}

	score := 0
	var reasons []string
	var sections []peSection
	entryInside := false
	sectionLimit := numSections
	if sectionLimit > 96 {
		sectionLimit = 96
	}
	for i := 0; i < sectionLimit; i++ {
		off := sectionTable + i*40
		name := strings.TrimRight(string(data[off:off+8]), "\x00")
		lower := strings.ToLower(name)
		virtualSize := binary.LittleEndian.Uint32(data[off+8 : off+12])
		virtualAddr := binary.LittleEndian.Uint32(data[off+12 : off+16])
		rawSize := binary.LittleEndian.Uint32(data[off+16 : off+20])
		rawPtr := binary.LittleEndian.Uint32(data[off+20 : off+24])
		chars := binary.LittleEndian.Uint32(data[off+36 : off+40])
		executable := chars&0x20000000 != 0
		writable := chars&0x80000000 != 0
		sections = append(sections, peSection{
			name:        name,
			virtualAddr: virtualAddr,
			virtualSize: virtualSize,
			rawPtr:      rawPtr,
			rawSize:     rawSize,
		})

		if uint64(entryRVA) >= uint64(virtualAddr) && uint64(entryRVA) < uint64(virtualAddr)+uint64(max32(virtualSize, rawSize)) {
			entryInside = true
		}
		if !truncated && rawSize > 0 && (uint64(rawPtr)+uint64(rawSize) > uint64(len(data))) {
			score += 30
			reasons = append(reasons, fmt.Sprintf("section %q raw data extends past end of file", name))
		}
		if executable && writable {
			score += 30
			reasons = append(reasons, fmt.Sprintf("section %q is writable and executable", name))
		}
		if !truncated && executable && rawSize >= 1024 && rawPtr < uint32(len(data)) {
			end := int64(rawPtr) + int64(rawSize)
			if end > int64(len(data)) {
				end = int64(len(data))
			}
			if end > int64(rawPtr) {
				ent := shannonEntropy(data[rawPtr:end])
				if ent > 7.2 {
					score += 25
					reasons = append(reasons, fmt.Sprintf("high entropy (%.2f) in executable section %q", ent, name))
				}
			}
		}
		switch lower {
		case "upx0", "upx1", "upx2", ".packed", ".aspack", ".adata", "pec2", "pec1", ".petite", "nsp0", ".vmp0", ".vmp1":
			score += 25
			reasons = append(reasons, fmt.Sprintf("packer-style section name %q", name))
		}
	}
	if !entryInside {
		score += 25
		reasons = append(reasons, "entry point is outside all sections")
	}
	if importRVA, ok := peImportRVA(data, opt, magic); ok {
		importScore, importReasons := importHeuristicReasons(peImportNames(data, importRVA, sections, magic))
		score += importScore
		reasons = append(reasons, importReasons...)
	}
	if score > 100 {
		score = 100
	}
	return score, reasons
}

func max32(a, b uint32) uint32 {
	if a > b {
		return a
	}
	return b
}

// peImportRVA returns the RVA of the import directory when the optional
// header is large enough to contain the data-directory table.
func peImportRVA(data []byte, opt int, magic uint16) (uint32, bool) {
	dirCountOff, dirOff := opt+92, opt+96
	if magic == 0x20b {
		dirCountOff, dirOff = opt+108, opt+112
	}
	if dirCountOff+4 > len(data) || dirOff+16 > len(data) {
		return 0, false
	}
	if binary.LittleEndian.Uint32(data[dirCountOff:dirCountOff+4]) < 2 {
		return 0, false
	}
	rva := binary.LittleEndian.Uint32(data[dirOff+8 : dirOff+16])
	return rva, rva != 0
}

func peRVAToOffset(rva uint32, sections []peSection, size int) (uint32, bool) {
	for _, s := range sections {
		span := s.virtualSize
		if s.rawSize > span {
			span = s.rawSize
		}
		if uint64(rva) < uint64(s.virtualAddr) || uint64(rva) >= uint64(s.virtualAddr)+uint64(span) {
			continue
		}
		delta := uint64(rva - s.virtualAddr)
		if delta >= uint64(s.rawSize) {
			continue
		}
		off := uint64(s.rawPtr) + delta
		if off < uint64(size) {
			return uint32(off), true
		}
	}
	return 0, false
}

func peCString(data []byte, off int) string {
	if off < 0 || off >= len(data) {
		return ""
	}
	end := off
	for end < len(data) && end-off < 128 {
		b := data[end]
		if b == 0 {
			break
		}
		if b < 0x20 || b > 0x7e {
			return ""
		}
		end++
	}
	if end == off {
		return ""
	}
	return string(data[off:end])
}

func peCStringAtRVA(data []byte, rva uint32, sections []peSection) string {
	off, ok := peRVAToOffset(rva, sections, len(data))
	if !ok {
		return ""
	}
	return peCString(data, int(off))
}

// peImportNames parses the import table conservatively. Malformed or
// truncated tables yield whatever names were valid before the error.
func peImportNames(data []byte, importRVA uint32, sections []peSection, magic uint16) []string {
	off, ok := peRVAToOffset(importRVA, sections, len(data))
	if !ok {
		return nil
	}
	thunkSize := 4
	if magic == 0x20b {
		thunkSize = 8
	}
	var names []string
	for i := 0; i < 64; i++ {
		desc := int(off) + i*20
		if desc+20 > len(data) {
			break
		}
		originalFirstThunk := binary.LittleEndian.Uint32(data[desc : desc+4])
		nameRVA := binary.LittleEndian.Uint32(data[desc+12 : desc+16])
		firstThunk := binary.LittleEndian.Uint32(data[desc+16 : desc+20])
		if originalFirstThunk == 0 && nameRVA == 0 && firstThunk == 0 {
			break
		}
		dll := peCStringAtRVA(data, nameRVA, sections)
		thunkRVA := originalFirstThunk
		if thunkRVA == 0 {
			thunkRVA = firstThunk
		}
		thunkOff, ok := peRVAToOffset(thunkRVA, sections, len(data))
		if !ok {
			continue
		}
		for j := 0; j < 256; j++ {
			pos := int(thunkOff) + j*thunkSize
			if pos+thunkSize > len(data) {
				break
			}
			var value uint64
			if thunkSize == 8 {
				value = binary.LittleEndian.Uint64(data[pos : pos+8])
				if value&0x8000000000000000 != 0 {
					continue
				}
			} else {
				value = uint64(binary.LittleEndian.Uint32(data[pos : pos+4]))
				if value&0x80000000 != 0 {
					continue
				}
			}
			if value == 0 {
				break
			}
			nameOff, ok := peRVAToOffset(uint32(value), sections, len(data))
			if !ok || nameOff+2 > uint32(len(data)) {
				continue
			}
			name := peCString(data, int(nameOff)+2)
			if name == "" {
				continue
			}
			if dll != "" {
				name = dll + "!" + name
			}
			names = append(names, name)
		}
	}
	return names
}

func normalizeImportName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if i := strings.LastIndex(name, "!"); i >= 0 {
		name = name[i+1:]
	}
	name = strings.TrimPrefix(name, "_")
	if i := strings.Index(name, "@"); i > 0 {
		name = name[:i]
	}
	return name
}

// importHeuristicReasons turns suspicious API clusters into additive risk.
// Individual APIs are common in legitimate software; clusters are what matter.
func importHeuristicReasons(imports []string) (int, []string) {
	if len(imports) == 0 {
		return 0, nil
	}
	sets := map[string]map[string]int{
		"injection": {
			"virtualalloc":             1,
			"virtualprotect":           1,
			"writeprocessmemory":       2,
			"createremotethread":       3,
			"ntwritevirtualmemory":     3,
			"queueuserapc":             2,
			"setthreadcontext":         2,
			"openprocess":              1,
			"virtualallocex":           1,
			"ntmapviewofsection":       2,
			"mapviewofsection":         1,
			"createtoolhelp32snapshot": 1,
		},
		"credential": {
			"minidumpwritedump":  1,
			"lsaopenpolicy":      1,
			"lsaenumerate":       1,
			"credreadw":          1,
			"cryptunprotectdata": 1,
			"samopen":            1,
			"samquery":           1,
		},
		"network": {
			"urldownloadtofile": 1,
			"internetopen":      1,
			"internetopenurl":   1,
			"winhttpopen":       1,
			"winhttpconnect":    1,
			"wsastartup":        1,
			"wsaconnect":        1,
		},
		"anti": {
			"isdebuggerpresent":          1,
			"checkremotedebuggerpresent": 1,
			"ntqueryinformationprocess":  1,
			"ntsetinformationthread":     1,
		},
		"persist": {
			"createservicew":  1,
			"openscmanagerw":  1,
			"regsetvalueexw":  1,
			"regcreatekeyexw": 1,
		},
	}
	seen := make(map[string]bool, len(imports))
	counts := make(map[string]int)
	examples := make(map[string][]string)
	for _, raw := range imports {
		name := normalizeImportName(raw)
		if name == "" || seen[raw] {
			continue
		}
		seen[raw] = true
		for group, apis := range sets {
			if _, ok := apis[name]; !ok {
				continue
			}
			counts[group]++
			if len(examples[group]) < 3 {
				examples[group] = append(examples[group], name)
			}
		}
	}
	score := 0
	var reasons []string
	add := func(group string, points int, label string) {
		if points == 0 || counts[group] == 0 {
			return
		}
		score += points
		reasons = append(reasons, fmt.Sprintf("%s (%s)", label, strings.Join(examples[group], ", ")))
	}
	switch {
	case counts["injection"] >= 3:
		add("injection", 30, "process-injection API cluster")
	case counts["injection"] >= 2:
		add("injection", 20, "memory-manipulation API cluster")
	}
	if counts["credential"] > 0 {
		add("credential", 40, "credential-access API imports")
	}
	if counts["network"] >= 2 {
		add("network", 15, "network-download API imports")
	}
	if counts["anti"] >= 2 {
		add("anti", 20, "anti-analysis API imports")
	}
	if counts["persist"] >= 2 {
		add("persist", 15, "service/registry persistence API imports")
	}
	if score > 100 {
		score = 100
	}
	return score, reasons
}

func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	total := float64(len(data))
	entropy := 0.0
	for _, n := range counts {
		if n == 0 {
			continue
		}
		p := float64(n) / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}
