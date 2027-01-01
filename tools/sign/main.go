// sign подписывает архив релиза. Закрытый ключ лежит вне репозитория.
//
//	go run ./tools/sign keygen ФАЙЛ_КЛЮЧА
//	go run ./tools/sign ФАЙЛ_КЛЮЧА ВЕРСИЯ АРХИВ.zip   создаёт АРХИВ.zip.sig
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"zapret-autopilot/selfup"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(a []string) error {
	if len(a) == 2 && a[0] == "keygen" {
		pub, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(a[1], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // готовый ключ не затираем
		if err != nil {
			return err
		}
		if _, err := f.WriteString(base64.StdEncoding.EncodeToString(key.Seed()) + "\n"); err != nil {
			return err
		}
		fmt.Println("Открытый ключ для программы:", base64.StdEncoding.EncodeToString(pub))
		return f.Close()
	}
	if len(a) != 3 {
		return fmt.Errorf("нужно: sign keygen ФАЙЛ или sign ФАЙЛ_КЛЮЧА ВЕРСИЯ АРХИВ")
	}
	b, err := os.ReadFile(a[0])
	if err != nil {
		return err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return fmt.Errorf("это не файл ключа")
	}
	key := ed25519.NewKeyFromSeed(seed)
	if filepath.Base(a[2]) != selfup.File(a[1]) {
		return fmt.Errorf("архив версии %s должен называться %s", a[1], selfup.File(a[1]))
	}
	z, err := os.ReadFile(a[2])
	if err != nil {
		return err
	}
	h := sha256.Sum256(z)
	sig := selfup.Sign(key, a[1], int64(len(z)), hex.EncodeToString(h[:]))
	pub := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	if _, _, err := selfup.Verify(pub, a[1], sig); err != nil {
		return err
	}
	fmt.Println("Подписано ключом", pub)
	return os.WriteFile(a[2]+".sig", []byte(sig), 0o644)
}
