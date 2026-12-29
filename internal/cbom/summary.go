package cbom

import (
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
)

func PrintSummary(bom BOM) {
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

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "\nTARGET\tKEY EXCHANGE\tCERT KEY\tEXPIRES\tRISK\tCERT-IN P256")
	fmt.Fprintln(w, "------\t------------\t--------\t-------\t----\t------------")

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

		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", target, kex, keyAlgo, expires, risk, certInWarn)
	}
	w.Flush()
}
