package scanner

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

type SSHResult struct {
	Target     string
	Banner     string
	KEXOffered []string
	HasPQC     bool
	Selected   string
	Risk       string
}

func ScanSSH(host string, port int, timeout time.Duration) (*SSHResult, error) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, fmt.Errorf("SSH dial failed for %s: %w", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	br := bufio.NewReader(conn)
	// 1. Read server banner (e.g. SSH-2.0-OpenSSH_10.0)
	banner, err := br.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("read banner: %w", err)
	}
	// Send minimal client banner to trigger SSH_MSG_KEXINIT
	if _, err := conn.Write([]byte("SSH-2.0-pqc-scout_0.4\r\n")); err != nil {
		return nil, fmt.Errorf("write banner: %w", err)
	}

	// 2. Read SSH binary packet header (4-byte packet_length, 1-byte padding_length)
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return nil, fmt.Errorf("read kexinit header: %w", err)
	}
	pktLen := binary.BigEndian.Uint32(hdr[:4])
	if pktLen > 65536 {
		return nil, fmt.Errorf("unexpected ssh packet size: %d", pktLen)
	}
	payload := make([]byte, pktLen-1)
	if _, err := io.ReadFull(br, payload); err != nil {
		return nil, fmt.Errorf("read kexinit payload: %w", err)
	}
	// payload[0] == 20 (SSH_MSG_KEXINIT), payload[1:17] == 16-byte cookie
	if len(payload) < 21 || payload[0] != 20 {
		return nil, fmt.Errorf("expected SSH_MSG_KEXINIT (20), got %d", payload[0])
	}
	kexLen := binary.BigEndian.Uint32(payload[17:21])
	if int(21+kexLen) > len(payload) {
		return nil, fmt.Errorf("truncated kex_algorithms list")
	}
	kexList := strings.Split(string(payload[21:21+kexLen]), ",")

	res := &SSHResult{
		Target:     addr,
		Banner:     strings.TrimSpace(banner),
		KEXOffered: kexList,
		Risk:       "HIGH",
	}
	for _, k := range kexList {
		if k == "mlkem768x25519-sha256" || k == "sntrup761x25519-sha512" {
			res.HasPQC = true
			res.Selected = k
			res.Risk = "LOW"
			break
		}
	}
	if res.Selected == "" && len(kexList) > 0 {
		res.Selected = kexList[0]
	}
	return res, nil
}
