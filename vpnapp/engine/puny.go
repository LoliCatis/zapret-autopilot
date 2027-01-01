package engine

import "golang.org/x/net/idna"

// puny переводит имена вроде «пример.рф» в вид, который понимает движок.
func puny(s string) string {
	p, err := idna.Lookup.ToASCII(s)
	if err != nil {
		return ""
	}
	return p
}
