//go:build !windows

package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
)

func aead() (cipher.AEAD, error) {
	k, err := key()
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func seal(b []byte) ([]byte, error) {
	a, err := aead()
	if err != nil {
		return nil, err
	}
	n := make([]byte, a.NonceSize())
	rand.Read(n)
	return a.Seal(n, n, b, nil), nil
}

func open(b []byte) ([]byte, error) {
	a, err := aead()
	if err != nil {
		return nil, err
	}
	if len(b) < a.NonceSize() {
		return nil, errors.New("файл повреждён")
	}
	return a.Open(nil, b[:a.NonceSize()], b[a.NonceSize():], nil)
}
