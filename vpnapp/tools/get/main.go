// Get открывает сайт и печатает код ответа. Проверка live.py копирует его под
// разными именами и смотрит, какая копия пошла через VPN.
package main

import (
	"fmt"
	"net/http"
	"os"
	"time"
)

func main() {
	c := http.Client{Timeout: 12 * time.Second}
	r, err := c.Get("https://" + os.Args[1] + "/")
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	r.Body.Close()
	fmt.Println("HTTP", r.StatusCode)
}
