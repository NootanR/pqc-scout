package scanner

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"time"

	"pqc-scout/internal/cbom"
)

type Summary struct {
	KeyExchange      string
	IsQuantumSafeKEX bool
	AssetCount       int
}

func ScanTLS(target, port string, insecure bool) (cbom.BOM, Summary, error) {
	addr := net.JoinHostPort(target, port)
	dialer := &net.Dialer{Timeout: 10 * time.Second}

	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName:         target,
		InsecureSkipVerify: insecure,
	})
	if err != nil {
		return cbom.BOM{}, Summary{}, fmt.Errorf("TLS dial failed for %s: %w", addr, err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return cbom.BOM{}, Summary{}, fmt.Errorf("no peer certificates presented")
	}
	hasP256, p256Certs := HasECDSAP256InChain(state.PeerCertificates)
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

	kexQuantumLevel := 0
	if pqSafe {
		kexQuantumLevel = 3
	}

	riskLabel := "HIGH"
	if pqSafe {
		riskLabel = "MEDIUM"
	}

	kexRef := fmt.Sprintf("crypto/algorithm/%s@%s", kexName, target)
	certKeyRef := fmt.Sprintf("crypto/algorithm/%s-%d@%s", leaf.PublicKeyAlgorithm.String(), keySize, target)
	certRef := fmt.Sprintf("crypto/certificate/%s", target)
	protoRef := fmt.Sprintf("crypto/protocol/tls@%s", addr)

	certComp := cbom.Component{
		Type:   "cryptographic-asset",
		BOMRef: certRef,
		Name:   leaf.Subject.CommonName,
		CryptoProperties: &cbom.CryptoProperties{
			AssetType: "certificate",
			CertificateProperties: &cbom.CertificateProperties{
				SubjectName:        leaf.Subject.CommonName,
				IssuerName:         leaf.Issuer.CommonName,
				NotValidAfter:      leaf.NotAfter.UTC().Format(time.RFC3339),
				SignatureAlgorithm: leaf.SignatureAlgorithm.String(),
				SubjectPublicKey:   certKeyRef,
			},
		},
		Properties: []cbom.Property{
			{Name: "pqc-scout:quantum-risk", Value: riskLabel},
		},
	}

	if hasP256 {
		certComp.Properties = append(certComp.Properties, cbom.Property{
			Name:  "pqc-scout:cert-in-ciad-2026-0063-warning",
			Value: fmt.Sprintf("ECDSA-P256 found in chain: %s", strings.Join(p256Certs, ", ")),
		})
	} else {
		certComp.Properties = append(certComp.Properties, cbom.Property{
			Name:  "pqc-scout:cert-in-ciad-2026-0063-warning",
			Value: "NONE",
		})
	}

	bom := cbom.BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
		Metadata: cbom.Metadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: []cbom.Tool{
				{Vendor: "pqc-scout", Name: "pqc-scout", Version: "0.1.0"},
			},
		},
		Components: []cbom.Component{
			{
				Type:   "cryptographic-asset",
				BOMRef: kexRef,
				Name:   kexName,
				CryptoProperties: &cbom.CryptoProperties{
					AssetType: "algorithm",
					AlgorithmProperties: &cbom.AlgorithmProperties{
						Primitive:           "kem",
						NISTQuantumSecurity: kexQuantumLevel,
					},
				},
				Properties: []cbom.Property{
					{Name: "pqc-scout:target", Value: addr},
					{Name: "pqc-scout:quantum-safe-kex", Value: fmt.Sprintf("%t", pqSafe)},
				},
			},
			{
				Type:   "cryptographic-asset",
				BOMRef: certKeyRef,
				Name:   fmt.Sprintf("%s-%d", leaf.PublicKeyAlgorithm.String(), keySize),
				CryptoProperties: &cbom.CryptoProperties{
					AssetType: "algorithm",
					AlgorithmProperties: &cbom.AlgorithmProperties{
						Primitive:              "signature",
						ParameterSetIdentifier: fmt.Sprintf("%d", keySize),
						NISTQuantumSecurity:    0,
					},
				},
			},
			certComp,
			{
				Type:   "cryptographic-asset",
				BOMRef: protoRef,
				Name:   tls.VersionName(state.Version),
				CryptoProperties: &cbom.CryptoProperties{
					AssetType: "protocol",
					ProtocolProperties: &cbom.ProtocolProperties{
						Type:    "tls",
						Version: tls.VersionName(state.Version),
						CipherSuites: []cbom.CipherSuite{
							{Name: tls.CipherSuiteName(state.CipherSuite)},
						},
					},
				},
				Properties: []cbom.Property{
					{Name: "pqc-scout:kex-ref", Value: kexRef},
					{Name: "pqc-scout:cert-ref", Value: certRef},
				},
			},
		},
	}

	return bom, Summary{
		KeyExchange:      kexName,
		IsQuantumSafeKEX: pqSafe,
		AssetCount:       len(bom.Components),
	}, nil
}

// HasECDSAP256InChain returns true and the matching subject CNs if any cert
// in the presented chain uses an ECDSA P-256 public key.
func HasECDSAP256InChain(certs []*x509.Certificate) (bool, []string) {
	var hits []string
	for _, cert := range certs {
		if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); ok && pub.Curve == elliptic.P256() {
			name := cert.Subject.CommonName
			if name == "" {
				name = cert.Issuer.CommonName
			}
			hits = append(hits, name)
		}
	}
	return len(hits) > 0, hits
}

func isPQCGroup(curve tls.CurveID) bool {
	switch curve {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	default:
		return false
	}
}
