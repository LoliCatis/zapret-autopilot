package apps

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

func lnk(path, args string) []byte {
	b := make([]byte, 0x4c)
	le := binary.LittleEndian
	le.PutUint32(b, 0x4c)
	le.PutUint32(b[0x14:], 1|2|32|128)
	b = append(b, 2, 0, 9, 9) // список папок
	in := make([]byte, 0x1c)
	le.PutUint32(in[4:], 0x1c)
	le.PutUint32(in[8:], 1)
	le.PutUint32(in[16:], 0x1c)
	in = append(append(in, path...), 0)
	le.PutUint32(in, uint32(len(in)))
	b = append(b, in...)
	u := utf16.Encode([]rune(args))
	b = le.AppendUint16(b, uint16(len(u)))
	for _, x := range u {
		b = le.AppendUint16(b, x)
	}
	return b
}

func TestTarget(t *testing.T) {
	id := func(b []byte) string { return string(b) }
	for _, c := range [][3]string{
		{`C:\Program Files\Google\Chrome\chrome.exe`, "", "chrome.exe"},
		{`C:\Users\u\AppData\Local\Discord\Update.exe`, `--processStart Discord.exe`, "Discord.exe"},
		{`C:\docs\readme.txt`, "", ""},
	} {
		if got := target(lnk(c[0], c[1]), id); got != c[2] {
			t.Errorf("%q: %q", c[0], got)
		}
	}
	full := lnk(`C:\a.exe`, "x")
	for i := range full { // обрезанный ярлык не роняет программу
		target(full[:i], id)
	}
}

func FuzzTarget(f *testing.F) {
	f.Add(lnk(`C:\a.exe`, "--processStart b.exe"))
	f.Fuzz(func(t *testing.T, b []byte) { target(b, func(b []byte) string { return string(b) }) })
}
