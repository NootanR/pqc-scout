package scanner

import (
	"crypto/tls"
	"fmt"
	"net"
	"time"
)

type MiddleboxResult struct {
	Target       string
	ClassicalOK  bool
	ClassicalKEX string
	ClassicalMs  int64
	HybridOK     bool
	HybridKEX    string
	HybridMs     int64
	DeltaMs      int64
	Status       string // OK, DOWNGRADED, MIDDLEBOX-DROP, PQ-LATENCY-SPIKE, BOTH-FAILED
	HybridError  string
}

func runSingleProbe(host, port string, curves []tls.CurveID, insecure bool, timeout time.Duration) (ok bool, kex string, ms int64, err error) {
	addr := net.JoinHostPort(host, port)
	dialer := &net.Dialer{Timeout: timeout}
	cfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: insecure,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   curves,
	}

	start := time.Now()
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, cfg)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return false, "", elapsed, err
	}
	defer conn.Close()

	state := conn.ConnectionState()
	return true, state.CurveID.String(), elapsed, nil
}

// DiffMiddlebox compares a classical TLS 1.3 ClientHello against a hybrid
// X25519MLKEM768 ClientHello to detect middlebox drops, downgrades, or HRR latency.
func DiffMiddlebox(host, port string, insecure bool, timeout time.Duration) MiddleboxResult {
	res := MiddleboxResult{Target: net.JoinHostPort(host, port)}
	// Pre-resolve DNS so Probe A isn't penalized by cold lookup latency
	_, _ = net.LookupHost(host)
	cOK, cKEX, cMs, _ := runSingleProbe(host, port, []tls.CurveID{tls.X25519, tls.CurveP256}, insecure, timeout)
	res.ClassicalOK, res.ClassicalKEX, res.ClassicalMs = cOK, cKEX, cMs

	hOK, hKEX, hMs, hErr := runSingleProbe(host, port, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, insecure, timeout)
	res.HybridOK, res.HybridKEX, res.HybridMs = hOK, hKEX, hMs
	if hErr != nil {
		res.HybridError = hErr.Error()
	}

	res.DeltaMs = res.HybridMs - res.ClassicalMs

	switch {
	case !cOK && !hOK:
		res.Status = "BOTH-FAILED"
	case cOK && !hOK:
		res.Status = "MIDDLEBOX-DROP"
	case hOK && hKEX != tls.X25519MLKEM768.String():
		res.Status = "DOWNGRADED"
	case hOK && res.DeltaMs > 150:
		res.Status = "PQ-LATENCY-SPIKE"
	default:
		res.Status = "OK"
	}

	return res
}

func PrintMiddleboxResult(r MiddleboxResult) {
	fmt.Printf("Middlebox Diff -> %s\n", r.Target)
	fmt.Printf("  Probe A (Classical): ok=%t | kex=%s | %dms\n", r.ClassicalOK, r.ClassicalKEX, r.ClassicalMs)
	fmt.Printf("  Probe B (Hybrid PQ): ok=%t | kex=%s | %dms\n", r.HybridOK, r.HybridKEX, r.HybridMs)
	fmt.Printf("  Delta: %+dms | Verdict: %s\n", r.DeltaMs, r.Status)
	if r.HybridError != "" {
		fmt.Printf("  Hybrid Error: %s\n", r.HybridError)
	}
}
