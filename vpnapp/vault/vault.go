// Package vault хранит подключения на диске зашифрованными. Открыть их может
// только тот же пользователь на этом же компьютере.
package vault

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// Load читает и расшифровывает файл. Нет файла, нет ошибки.
func Load(path string, v any) error {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if b, err = open(b); err != nil {
		return errors.New("сохранённые подключения не открылись: их зашифровал другой пользователь или другой компьютер")
	}
	return json.Unmarshal(b, v)
}

// Save шифрует и записывает.
func Save(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if b, err = seal(b); err != nil {
		return errors.New("подключение не зашифровалось, поэтому не сохранено")
	}
	return Write(path, b)
}

// Write заменяет файл целиком или не трогает его. Читать может только хозяин.
func Write(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path+".new", b, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}
