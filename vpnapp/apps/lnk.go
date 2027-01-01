package apps

import (
	"encoding/binary"
	"path"
	"strings"
	"unicode/utf16"
)

// target читает ярлык .lnk и отдаёт имя файла программы, например chrome.exe.
// ansi переводит текст старой кодировки Windows.
func target(b []byte, ansi func([]byte) string) string {
	le := binary.LittleEndian
	if len(b) < 0x4c || le.Uint32(b) != 0x4c {
		return ""
	}
	flags, p := le.Uint32(b[0x14:]), 0x4c
	const idList, linkInfo, name, rel, dir, args, unicode = 1, 2, 4, 8, 16, 32, 128
	if flags&idList != 0 {
		if p+2 > len(b) {
			return ""
		}
		p += 2 + int(le.Uint16(b[p:]))
	}
	exe := ""
	if flags&linkInfo != 0 {
		if p+4 > len(b) {
			return ""
		}
		n := int(le.Uint32(b[p:]))
		if n < 0x1c || p+n > len(b) {
			return ""
		}
		in := b[p : p+n]
		if off := int(le.Uint32(in[16:])); le.Uint32(in[8:])&1 != 0 && off > 0 && off < n {
			s, _, _ := strings.Cut(string(in[off:]), "\x00")
			exe = ansi([]byte(s))
		}
		p += n
	}
	str := func(f uint32) string {
		if flags&f == 0 || p+2 > len(b) {
			return ""
		}
		n := int(le.Uint16(b[p:]))
		p += 2
		if flags&unicode == 0 {
			if p+n > len(b) {
				p = len(b)
				return ""
			}
			s := ansi(b[p : p+n])
			p += n
			return s
		}
		if p+2*n > len(b) {
			p = len(b)
			return ""
		}
		u := make([]uint16, n)
		for i := range u {
			u[i] = le.Uint16(b[p+2*i:])
		}
		p += 2 * n
		return string(utf16.Decode(u))
	}
	str(name)
	r := str(rel)
	str(dir)
	a := str(args)
	if exe == "" {
		exe = r
	}
	exe = path.Base(strings.ReplaceAll(exe, `\`, "/"))
	// Discord и подобные запускаются через Update.exe --processStart Discord.exe.
	if f := strings.Fields(a); strings.EqualFold(exe, "update.exe") {
		for i, x := range f {
			if strings.EqualFold(x, "--processStart") && i+1 < len(f) {
				exe = strings.Trim(f[i+1], `"`)
			}
		}
	}
	if !strings.HasSuffix(strings.ToLower(exe), ".exe") {
		return ""
	}
	return exe
}
