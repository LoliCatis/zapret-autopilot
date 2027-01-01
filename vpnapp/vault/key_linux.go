package vault

import "crypto/rand"

// На Linux программа запускается только при разработке: ключ живёт до выхода.
var devKey = func() []byte { k := make([]byte, 32); rand.Read(k); return k }()

func key() ([]byte, error) { return devKey, nil }
