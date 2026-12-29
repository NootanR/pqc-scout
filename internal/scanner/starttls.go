package scanner

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"time"
)

// UpgradeSMTPStartTLS dials an SMTP server, upgrades via STARTTLS, and returns
// the negotiated TLS ConnectionState for normal pqc-scout inspection.
func UpgradeSMTPStartTLS(host string, port int, insecure bool, timeout time.Duration) (tls.ConnectionState, error) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer c.Close()

	cfg := &tls.Config{ServerName: host, InsecureSkipVerify: insecure}
	if err := c.StartTLS(cfg); err != nil {
		return tls.ConnectionState{}, fmt.Errorf("STARTTLS failed on %s: %w", addr, err)
	}
	state, ok := c.TLSConnectionState()
	if !ok {
		return tls.ConnectionState{}, fmt.Errorf("no TLS state after STARTTLS on %s", addr)
	}
	return state, nil
}
