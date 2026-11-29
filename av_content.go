package main

import (
	"path/filepath"
	"strings"
)

// Content heuristics for scripts and Office documents.
//
// These rules are deliberately conservative: a single suspicious token is
// common in legitimate administration scripts, so a file is only reported when
// at least two distinct indicator groups fire *and* the weighted score reaches
// avContentMinScore. Callers should still apply their own score threshold and
// reason count, exactly like the PE heuristics in analyzePE.

const (
	// avContentWindow bounds how much of a file these rules inspect.
	avContentWindow = 2 << 20 // 2 MiB

	// avContentMinScore is the weighted score a file must reach before the
	// content rules report a detection. No single indicator reaches it alone.
	avContentMinScore = 60

	// avContentMinBase64Blob is the shortest base64-looking run treated as an
	// obfuscated payload.
	avContentMinBase64Blob = 120

	// avContentMaxEscapePad is how many backtick or caret escapes count as
	// deliberate obfuscation padding.
	avContentMaxEscapePad = 20
)

// avContentIndicator is one weighted trait. Indicators are deduplicated by
// group, so several spellings of the same behaviour never count twice.
type avContentIndicator struct {
	group  string
	weight int
	reason string
	tokens []string               // lowercase substrings
	words  []string               // lowercase tokens that must stand alone
	detect func(text string) bool // structural checks (blobs, padding)
}

// avScriptIndicators applies to .ps1/.psm1/.psd1/.bat/.cmd/.js/.jse/.vbs/
// .vbe/.wsf/.hta. PowerShell and Windows Script Host traits share one table
// because .wsf/.hta containers can mix both, and group dedupe keeps the score
// honest.
var avScriptIndicators = []avContentIndicator{
	{
		group:  "encoded",
		weight: 25,
		reason: "base64-encoded command payload",
		tokens: []string{"-encodedcommand", "-enc ", "-enc\"", "-enc'", "-enc`", "frombase64string"},
	},
	{
		group:  "expression",
		weight: 20,
		reason: "dynamic expression evaluation (IEX/Invoke-Expression)",
		tokens: []string{"invoke-expression"},
		words:  []string{"iex"},
	},
	{
		group:  "download",
		weight: 20,
		reason: "downloads or fetches remote content",
		tokens: []string{
			"downloadstring", "downloadfile", "webclient", "invoke-webrequest",
			"start-bitstransfer", "urldownloadtofile", "msxml2.xmlhttp", "xmlhttp",
		},
	},
	{
		group:  "execution-policy",
		weight: 15,
		reason: "hidden window or execution-policy bypass",
		tokens: []string{
			"executionpolicy bypass", "executionpolicy unrestricted", "-nop",
			"-noprofile", "-w hidden", "-window hidden", "-windowstyle hidden",
		},
	},
	{
		group:  "amsi",
		weight: 30,
		reason: "AMSI bypass strings",
		tokens: []string{"amsiutils", "amsiscanbuffer", "amsiinitfailed", "amsi.dll"},
	},
	{
		group:  "credentials",
		weight: 30,
		reason: "credential theft tooling",
		tokens: []string{
			"mimikatz", "sekurlsa", "lsass", "procdump", "comsvcs.dll, minidump",
			"comsvcs.dll,minidump", "minidump", "ntds.dit",
		},
	},
	{
		group:  "persistence",
		weight: 15,
		reason: "persistence or remote execution mechanism",
		tokens: []string{
			"schtasks", "reg add", "currentversion\\run", "wmic process call create",
			"new-scheduledtask",
		},
	},
	{
		group:  "lolbin",
		weight: 15,
		reason: "living-off-the-land binary use",
		tokens: []string{
			"certutil -decode", "certutil -decodehex", "certutil -urlcache",
			"bitsadmin", "mshta", "rundll32", "regsvr32 /s",
		},
	},
	{
		group:  "activex",
		weight: 25,
		reason: "ActiveX object instantiation",
		tokens: []string{"activexobject"},
	},
	{
		group:  "wscript-shell",
		weight: 20,
		reason: "WScript.Shell object use",
		tokens: []string{"wscript.shell"},
	},
	{
		group:  "shell-application",
		weight: 20,
		reason: "Shell.Application object use",
		tokens: []string{"shell.application"},
	},
	{
		group:  "shell-run",
		weight: 15,
		reason: "launches a process through Run/Exec",
		tokens: []string{".run(", ".run ", ".run\"", ".exec(", ".exec ", ".exec\""},
	},
	{
		group:  "eval",
		weight: 25,
		reason: "dynamic evaluation with eval",
		words:  []string{"eval"},
	},
	{
		group:  "unescape",
		weight: 15,
		reason: "decodes strings with unescape",
		words:  []string{"unescape"},
	},
	{
		group:  "powershell",
		weight: 20,
		reason: "spawns PowerShell",
		tokens: []string{"powershell", "pwsh"},
	},
	{
		group:  "attribute-vb",
		weight: 15,
		reason: "VBA source attributes",
		tokens: []string{"attribute vb_"},
	},
	{
		group:  "base64-blob",
		weight: 10,
		reason: "long base64-like blob",
		detect: avHasLongBase64,
	},
	{
		group:  "escape-padding",
		weight: 10,
		reason: "heavy backtick or caret escape padding",
		detect: avHasEscapePadding,
	},
}

// avMacroIndicators applies to VBA-capable Office documents.
var avMacroIndicators = []avContentIndicator{
	{
		group:  "auto-open",
		weight: 25,
		reason: "document auto-open trigger",
		tokens: []string{"autoopen", "auto_open", "document_open", "workbook_open", "autoexec"},
	},
	{
		group:  "shell",
		weight: 20,
		reason: "shell execution",
		words:  []string{"shell"},
		tokens: []string{"shell.application", "wscript.shell"},
	},
	{
		group:  "create-object",
		weight: 20,
		reason: "CreateObject instantiation",
		tokens: []string{"createobject", "getobject"},
	},
	{
		group:  "download",
		weight: 25,
		reason: "downloads or fetches remote content",
		tokens: []string{"urldownloadtofile", "xmlhttp", "msxml2.xmlhttp", "downloadstring"},
	},
	{
		group:  "powershell",
		weight: 20,
		reason: "spawns PowerShell",
		tokens: []string{"powershell", "pwsh"},
	},
	{
		group:  "encoded",
		weight: 25,
		reason: "base64-encoded payload",
		tokens: []string{"frombase64string", "base64decode", "vbaen"},
	},
	{
		group:  "vba-source",
		weight: 10,
		reason: "VBA source markers",
		tokens: []string{"attribute vb_", "vba"},
	},
	{
		group:  "base64-blob",
		weight: 10,
		reason: "long base64-like blob",
		detect: avHasLongBase64,
	},
	{
		group:  "escape-padding",
		weight: 10,
		reason: "heavy backtick or caret escape padding",
		detect: avHasEscapePadding,
	},
}

// avPDFIndicators applies to PDF documents. PDFs are not scripts, but embedded
// JavaScript, launch actions, and attachments are the common delivery path for
// document malware. A single action is normal in forms and interactive PDFs, so
// the shared two-group/score threshold still applies.
var avPDFIndicators = []avContentIndicator{
	{
		group:  "javascript",
		weight: 30,
		reason: "embedded PDF JavaScript",
		tokens: []string{"/javascript", "/js"},
	},
	{
		group:  "launch",
		weight: 30,
		reason: "PDF launch or remote-action entry",
		tokens: []string{"/launch", "/submitform", "/importdata", "/gotoe"},
	},
	{
		group:  "embedded",
		weight: 25,
		reason: "embedded attachment or rich media",
		tokens: []string{"/embeddedfile", "/richmedia", "/xfa"},
	},
	{
		group:  "auto",
		weight: 20,
		reason: "automatic open or additional-action trigger",
		tokens: []string{"/openaction", "/aa"},
	},
	{
		group:  "obfuscation",
		weight: 20,
		reason: "obfuscated PDF JavaScript",
		tokens: []string{"fromcharcode", "atob(", "unescape(", "eval("},
	},
	{
		group:  "form-action",
		weight: 10,
		reason: "scripted form action",
		tokens: []string{"/acroform", "/aaction", "/jaction"},
	},
	{
		group:  "remote",
		weight: 5,
		reason: "references remote content",
		tokens: []string{"/uri", "http://", "https://"},
	},
	{
		group:  "encrypted",
		weight: 5,
		reason: "encrypted PDF object streams",
		tokens: []string{"/encrypt", "/objstm"},
	},
	{
		group:  "base64-blob",
		weight: 10,
		reason: "long base64-like blob",
		detect: avHasLongBase64,
	},
}

// analyzeAVContent returns kind, display name, score, and reasons.
// kind is "script", "macro", or "pdf"; empty kind means no content rule applies.
//
// The function never touches the network or runs a subprocess; it only inspects
// the supplied bytes (the caller decides how much of the file to read, and this
// function additionally caps itself at avContentWindow). Benign or inconclusive
// content returns "", "", 0, nil so callers can treat the zero value as "no
// finding".
func analyzeAVContent(path string, data []byte) (kind, name string, score int, reasons []string) {
	ext := strings.ToLower(filepath.Ext(path))
	kind = avContentKind(ext)
	if kind == "" || len(data) == 0 {
		return "", "", 0, nil
	}
	text := avContentText(data)
	if text == "" {
		return "", "", 0, nil
	}
	table := avScriptIndicators
	switch kind {
	case "macro":
		table = avMacroIndicators
	case "pdf":
		table = avPDFIndicators
	}
	score, reasons, groups := avMatchIndicators(text, avMaskBase64Blobs(text), table)
	if score < avContentMinScore || len(reasons) < 2 {
		return "", "", 0, nil
	}
	if score > 100 {
		score = 100
	}
	return kind, avContentName(kind, ext, groups), score, reasons
}

// avContentKind maps an extension to "script", "macro", "pdf", or "" (not
// applicable).
func avContentKind(ext string) string {
	switch ext {
	case ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".js", ".jse",
		".vbs", ".vbe", ".wsf", ".hta":
		return "script"
	case ".docm", ".xlsm", ".pptm", ".doc", ".xls", ".ppt",
		".dotm", ".xlam", ".potm":
		return "macro"
	case ".pdf":
		return "pdf"
	}
	return ""
}

// avContentName picks the display name shown in detections.
func avContentName(kind, ext string, groups map[string]bool) string {
	switch kind {
	case "macro":
		return "Suspicious Office macro"
	case "pdf":
		return "Suspicious PDF"
	}
	switch ext {
	case ".ps1", ".psm1", ".psd1":
		return "Suspicious PowerShell"
	}
	for _, group := range []string{"expression", "encoded", "amsi", "credentials", "execution-policy", "powershell"} {
		if groups[group] {
			return "Suspicious PowerShell"
		}
	}
	return "Suspicious script"
}

// avMatchIndicators scores text against a table. Each group contributes at most
// once, which both deduplicates reasons and stops one repeated token from
// inflating the score. tokenText is text with long base64 blobs masked so random
// binary data cannot impersonate short keywords such as "pwsh" or "eval".
func avMatchIndicators(text, tokenText string, table []avContentIndicator) (score int, reasons []string, groups map[string]bool) {
	groups = make(map[string]bool)
	for _, ind := range table {
		if groups[ind.group] {
			continue
		}
		if !avIndicatorHit(text, tokenText, ind) {
			continue
		}
		groups[ind.group] = true
		score += ind.weight
		reasons = append(reasons, ind.reason)
	}
	return score, reasons, groups
}

func avIndicatorHit(text, tokenText string, ind avContentIndicator) bool {
	if ind.detect != nil && ind.detect(text) {
		return true
	}
	for _, tok := range ind.tokens {
		if strings.Contains(tokenText, tok) {
			return true
		}
	}
	for _, word := range ind.words {
		if avContainsWord(tokenText, word) {
			return true
		}
	}
	return false
}

// avMaskBase64Blobs replaces long base64-looking runs with newlines. Without
// this, an embedded Wasm or image payload can contain arbitrary short tokens
// such as "pwsh" by chance and push a benign loader over the score threshold.
// Structural checks still run against the original text.
func avMaskBase64Blobs(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	runStart, run := -1, 0
	flush := func(end int) {
		if runStart < 0 {
			return
		}
		if run >= avContentMinBase64Blob {
			b.WriteByte('\n')
		} else {
			b.WriteString(text[runStart:end])
		}
		runStart, run = -1, 0
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '+', c == '/', c == '=':
			if runStart < 0 {
				runStart = i
			}
			run++
		case c == '\r' || c == '\n':
			if runStart < 0 {
				b.WriteByte(c)
				continue
			}
			// Base64 payloads are often wrapped; keep the run but preserve the
			// line break in case the run ends up below the mask threshold.
			flush(i)
			b.WriteByte(c)
		default:
			flush(i)
			b.WriteByte(c)
		}
	}
	flush(len(text))
	return b.String()
}

// avContainsWord reports whether word appears in text surrounded by non-word
// bytes, so short tokens such as "iex" or "eval" do not match inside longer
// identifiers.
func avContainsWord(text, word string) bool {
	if word == "" {
		return false
	}
	offset := 0
	for offset <= len(text) {
		rel := strings.Index(text[offset:], word)
		if rel < 0 {
			return false
		}
		start := offset + rel
		end := start + len(word)
		startOK := start == 0 || !avWordByte(text[start-1])
		endOK := end >= len(text) || !avWordByte(text[end])
		if startOK && endOK {
			return true
		}
		offset = start + 1
	}
	return false
}

func avWordByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// avHasLongBase64 looks for a long run of base64 alphabet characters. Carriage
// returns and newlines are tolerated because payloads are often wrapped; any
// other byte (spaces included) ends the run so ordinary prose cannot match.
func avHasLongBase64(text string) bool {
	run := 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '+', c == '/', c == '=':
			run++
			if run >= avContentMinBase64Blob {
				return true
			}
		case c == '\r' || c == '\n':
			// Wrapped payload: keep the current run.
		default:
			run = 0
		}
	}
	return false
}

// avHasEscapePadding spots backtick (PowerShell) or caret (cmd) padding, which
// is used to break up keywords in obfuscated scripts.
func avHasEscapePadding(text string) bool {
	return strings.Count(text, "`") >= avContentMaxEscapePad ||
		strings.Count(text, "^") >= avContentMaxEscapePad
}

// avContentText converts file bytes into lowercase searchable text. UTF-16LE
// documents (common in Office files) are decoded first; other binary bytes are
// folded to newlines so matches cannot span arbitrary machine data.
func avContentText(data []byte) string {
	if len(data) > avContentWindow {
		data = data[:avContentWindow]
	}
	if len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE {
		return strings.ToLower(avDecodeUTF16LE(data[2:]))
	}
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		data = data[3:]
	}
	if avLooksUTF16LE(data) {
		return strings.ToLower(avDecodeUTF16LE(data))
	}
	return strings.ToLower(avPrintableText(data))
}

// avLooksUTF16LE samples the buffer for the ASCII-in-UTF-16LE shape: a NUL in
// most odd positions.
func avLooksUTF16LE(data []byte) bool {
	sample := data
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	if len(sample) < 16 {
		return false
	}
	pairs, highZero := 0, 0
	for i := 0; i+1 < len(sample); i += 2 {
		pairs++
		if sample[i+1] == 0 && sample[i] != 0 {
			highZero++
		}
	}
	return pairs >= 8 && highZero*10 >= pairs*6
}

func avDecodeUTF16LE(data []byte) string {
	var b strings.Builder
	b.Grow(len(data)/2 + 1)
	for i := 0; i+1 < len(data); i += 2 {
		r := rune(uint16(data[i]) | uint16(data[i+1])<<8)
		switch {
		case r == 0:
			b.WriteByte('\n')
		case r == '\t' || r == '\n' || r == '\r':
			b.WriteByte(byte(r))
		case r < 0x20:
			b.WriteByte('\n')
		case r >= 0xD800 && r <= 0xDFFF:
			// Lone surrogate half: skip rather than emit invalid UTF-8.
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// avPrintableText keeps printable ASCII and line breaks, replacing every other
// byte with a newline.
func avPrintableText(data []byte) string {
	var b strings.Builder
	b.Grow(len(data))
	for _, c := range data {
		switch {
		case c == '\t' || c == '\n' || c == '\r':
			b.WriteByte(c)
		case c >= 0x20 && c < 0x7f:
			b.WriteByte(c)
		default:
			b.WriteByte('\n')
		}
	}
	return b.String()
}
