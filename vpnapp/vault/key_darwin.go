package vault

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

const service = "ZapretVPN"

// key лежит в Связке ключей. Передаётся через ввод, а не параметром: параметры
// чужих программ на Маке видны всем.
func key() ([]byte, error) {
	out, err := exec.Command("/usr/bin/security", "find-generic-password", "-s", service, "-a", "connections", "-w").Output()
	if err == nil {
		if k, err := hex.DecodeString(strings.TrimSpace(string(out))); err == nil && len(k) == 32 {
			return k, nil
		}
		return nil, errors.New("ключ в Связке ключей повреждён")
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 44 { // 44: такой записи ещё нет
		return nil, errors.New("Связка ключей не открылась")
	}
	k := make([]byte, 32)
	rand.Read(k)
	c := exec.Command("/usr/bin/security", "-i")
	c.Stdin = strings.NewReader(fmt.Sprintf("add-generic-password -s %s -a connections -w %s\n", service, hex.EncodeToString(k)))
	if err := c.Run(); err != nil {
		return nil, errors.New("Связка ключей не приняла ключ")
	}
	return k, nil
}
