package split

import "net"

// На Windows работает настоящий запрет, этот пакет там не используется.
func sendLost(c *net.TCPConn, p []byte) error { _, err := c.Write(p); return err }
func sendOOB(c *net.TCPConn, p []byte) error  { _, err := c.Write(p); return err }
