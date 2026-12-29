package cbom

import (
	"encoding/csv"
	"fmt"
	"os"
	"strings"
)

func WriteCSV(path string, bom BOM) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create csv %s: %w", path, err)
	}
	defer f.Close()

	w := csv.NewWriter(f)
	defer w.Flush()

	if err := w.Write([]string{"Target", "Key Exchange", "Cert Key", "Expires", "Quantum Risk"}); err != nil {
		return err
	}

	kexByTarget := make(map[string]string)
	for _, c := range bom.Components {
		if c.CryptoProperties != nil && c.CryptoProperties.AssetType == "algorithm" &&
			c.CryptoProperties.AlgorithmProperties != nil && c.CryptoProperties.AlgorithmProperties.Primitive == "kem" {
			target := strings.TrimPrefix(c.BOMRef, "crypto/algorithm/")
			if idx := strings.LastIndex(target, "@"); idx != -1 {
				kexByTarget[target[idx+1:]] = c.Name
			}
		}
	}

	for _, c := range bom.Components {
		if c.CryptoProperties == nil || c.CryptoProperties.AssetType != "certificate" || c.CryptoProperties.CertificateProperties == nil {
			continue
		}
		target := strings.TrimPrefix(c.BOMRef, "crypto/certificate/")
		kex := kexByTarget[target]
		if kex == "" {
			kex = "UNKNOWN"
		}

		certProps := c.CryptoProperties.CertificateProperties
		keyAlgo := strings.TrimPrefix(certProps.SubjectPublicKey, "crypto/algorithm/")
		if idx := strings.LastIndex(keyAlgo, "@"); idx != -1 {
			keyAlgo = keyAlgo[:idx]
		}

		expires := certProps.NotValidAfter
		if len(expires) >= 10 {
			expires = expires[:10]
		}

		risk := "UNKNOWN"
		certInWarn := "OK"
		for _, p := range c.Properties {
			if p.Name == "pqc-scout:quantum-risk" {
				risk = p.Value
			}
			if p.Name == "pqc-scout:cert-in-ciad-2026-0063-warning" && p.Value != "NONE" && p.Value != "" {
				certInWarn = "WARN"
			}
		}

		if err := w.Write([]string{target, kex, keyAlgo, expires, risk, certInWarn}); err != nil {
			return err
		}

		if err := w.Write([]string{"Target", "Key Exchange", "Cert Key", "Expires", "risk", "CERT-In P256"}); err != nil {
			return err
		}
	}

	return w.Error()
}
