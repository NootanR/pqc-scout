package scanner

/*
func ScanTLS(target, port string) (cbom.Report, error) {
	addr := net.JoinHostPort(target, port)
	dialer := &net.Dialer{Timeout: 10 * time.Second}

	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName: target,
	})
	if err != nil {
		return cbom.Report{}, fmt.Errorf("TLS dial failed for %s: %w", addr, err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return cbom.Report{}, fmt.Errorf("no peer certificates presented")
	}
	leaf := state.PeerCertificates[0]

	var keySize int
	switch pub := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		keySize = pub.N.BitLen()
	case *ecdsa.PublicKey:
		keySize = pub.Curve.Params().BitSize
	case ed25519.PublicKey:
		keySize = 256
	}

	pqSafe := isPQCGroup(state.CurveID)
	kexName := state.CurveID.String()
	if state.CurveID == 0 {
		kexName = "UNKNOWN_OR_TLS12_RSA"
	}

	return cbom.Report{
		BOMFormat:        "CycloneDX",
		SpecVersion:      "1.6",
		Target:           target,
		Timestamp:        time.Now().UTC().Format(time.RFC3339),
		TLSVersion:       tls.VersionName(state.Version),
		CipherSuite:      tls.CipherSuiteName(state.CipherSuite),
		KeyExchange:      kexName,
		IsQuantumSafeKEX: pqSafe,
		QuantumRisk:      assessRisk(pqSafe),
		Certificate: cbom.CertDetails{
			Subject:            leaf.Subject.CommonName,
			Issuer:             leaf.Issuer.CommonName,
			PublicKeyAlgorithm: leaf.PublicKeyAlgorithm.String(),
			KeySize:            keySize,
			SignatureAlgorithm: leaf.SignatureAlgorithm.String(),
			NotAfter:           leaf.NotAfter.UTC().Format(time.RFC3339),
		},
	}, nil
}

func isPQCGroup(curve tls.CurveID) bool {
	switch curve {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	default:
		return false
	}
}

func assessRisk(isPQC bool) string {
	if isPQC {
		return "MEDIUM (Hybrid PQ key exchange active; certificate still uses classical RSA/ECC)"
	}
	return "HIGH (Classical key exchange vulnerable to Harvest-Now-Decrypt-Later)"
}
*/
