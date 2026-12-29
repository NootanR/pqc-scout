package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"pqc-scout/internal/cbom"
	"pqc-scout/internal/scanner"
)

func main() {
	target := flag.String("target", "", "Single target hostname to scan")
	file := flag.String("file", "", "Path to newline-delimited targets file")
	port := flag.String("port", "443", "Target port")
	out := flag.String("out", "cbom-report.json", "Output JSON file path")
	workers := flag.Int("workers", 5, "Concurrent scan workers (with --file)")
	csvOut := flag.String("csv", "", "Optional path to export summary table as CSV (e.g., report.csv)")
	insecure := flag.Bool("insecure", false, "Skip TLS certificate verification (for self-signed/local targets)")
	failOnHigh := flag.Bool("fail-on-high", false, "Exit with code 1 if any target has HIGH quantum risk")
	reportOut := flag.String("report", "", "Optional path to export Markdown executive report (e.g., report.md)")
	proto := flag.String("proto", "https", "Protocol to scan: https (443), ssh (22), ldaps (636), smtp (587/25)")
	diffMiddlebox := flag.Bool("diff-middlebox", false, "Run classical vs hybrid X25519MLKEM768 two-probe middlebox diff")
	emitProxy := flag.String("emit-proxy", "", "Export pqc-proxy YAML config for HIGH-risk endpoints (e.g., fix.yaml)")

	flag.Parse()

	portSet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "port" {
			portSet = true
		}
	})
	if !portSet {
		switch strings.ToLower(*proto) {
		case "ssh":
			*port = "22"
		case "ldaps":
			*port = "636"
		case "smtp":
			*port = "587"
		default:
			*port = "443"
		}
	}

	var bom cbom.BOM

	if *file != "" {
		targets, err := scanner.ReadTargets(*file)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		var errs []string
		bom, errs = scanner.ScanBatch(targets, *port, *workers)
		if err := cbom.Write(*out, bom); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to write %s: %v\n", *out, err)
			os.Exit(1)
		}
		fmt.Printf("Batch complete -> %s (%d targets, %d CBOM assets, %d errors)\n",
			*out, len(targets), len(bom.Components), len(errs))
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "  [warn] %s\n", e)
		}
	} else {
		if *target == "" {
			*target = "google.com"
		}

		portNum, err := strconv.Atoi(*port)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Invalid port %q: %v\n", *port, err)
			os.Exit(1)
		}
		if *diffMiddlebox {
			res := scanner.DiffMiddlebox(*target, *port, *insecure, 10*time.Second)
			scanner.PrintMiddleboxResult(res)
			if *failOnHigh && (res.Status == "MIDDLEBOX-DROP" || res.Status == "DOWNGRADED") {
				os.Exit(1)
			}
			return
		}
		switch strings.ToLower(*proto) {
		case "ssh":
			res, err := scanner.ScanSSH(*target, portNum, 10*time.Second)
			if err != nil {
				fmt.Fprintf(os.Stderr, "%v\n", err)
				os.Exit(1)
			}
			bom = SSHToBOM(res)
			if err := cbom.Write(*out, bom); err != nil {
				fmt.Fprintf(os.Stderr, "Failed to write %s: %v\n", *out, err)
				os.Exit(1)
			}
			fmt.Printf("SSH Scan complete -> %s (%s | Banner: %s | Selected: %s | PQ-safe: %t | Risk: %s)\n",
				*out, res.Target, res.Banner, res.Selected, res.HasPQC, res.Risk)
			if *failOnHigh && res.Risk == "HIGH" {
				fmt.Fprintf(os.Stderr, "[FAIL] Policy gate triggered: HIGH quantum-risk SSH KEX (%s).\n", res.Selected)
				os.Exit(1)
			}
			return

		case "smtp":
			state, err := scanner.UpgradeSMTPStartTLS(*target, portNum, *insecure, 10*time.Second)
			if err != nil {
				fmt.Fprintf(os.Stderr, "%v\n", err)
				os.Exit(1)
			}
			fmt.Printf("SMTP STARTTLS complete -> %s:%d (TLS %x | CurveID: %s | Certs: %d)\n",
				*target, portNum, state.Version, state.CurveID, len(state.PeerCertificates))
			return

		case "ldaps", "https":
			var summary scanner.Summary
			bom, summary, err = scanner.ScanTLS(*target, *port, *insecure)
			if err != nil {
				fmt.Fprintf(os.Stderr, "%v\n", err)
				os.Exit(1)
			}
			if err := cbom.Write(*out, bom); err != nil {
				fmt.Fprintf(os.Stderr, "Failed to write %s: %v\n", *out, err)
				os.Exit(1)
			}
			fmt.Printf("Scan complete -> %s (%d CBOM assets | KEX: %s | PQ-safe: %t)\n",
				*out, summary.AssetCount, summary.KeyExchange, summary.IsQuantumSafeKEX)

		default:
			fmt.Fprintf(os.Stderr, "Unsupported protocol %q (use: https, ssh, ldaps, smtp)\n", *proto)
			os.Exit(1)
		}
	}

	cbom.PrintSummary(bom)

	if *csvOut != "" {
		if err := cbom.WriteCSV(*csvOut, bom); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to write CSV %s: %v\n", *csvOut, err)
			os.Exit(1)
		}
		fmt.Printf("CSV summary exported -> %s\n", *csvOut)
	}

	if *reportOut != "" {
		if err := cbom.WriteMarkdownReport(*reportOut, bom); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to write report %s: %v\n", *reportOut, err)
			os.Exit(1)
		}
		fmt.Printf("Executive report exported -> %s\n", *reportOut)
	}

	if *emitProxy != "" {
		if err := cbom.WriteProxyConfig(*emitProxy, bom); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to write proxy config %s: %v\n", *emitProxy, err)
			os.Exit(1)
		}
		fmt.Printf("pqc-proxy remediation config exported -> %s\n", *emitProxy)
	}

	if *failOnHigh {
		highCount := countHighRisk(bom)
		if highCount > 0 {
			fmt.Fprintf(os.Stderr, "[FAIL] Policy gate triggered: %d HIGH quantum-risk certificate(s) found.\n", highCount)
			os.Exit(1)
		}
		fmt.Println("[PASS] Policy gate passed: no HIGH quantum-risk endpoints found.")
	}
}

func countHighRisk(bom cbom.BOM) int {
	count := 0
	for _, c := range bom.Components {
		for _, p := range c.Properties {
			if p.Name == "pqc-scout:quantum-risk" && p.Value == "HIGH" {
				count++
			}
		}
	}
	return count
}

func SSHToBOM(res *scanner.SSHResult) cbom.BOM {
	return cbom.BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Components: []cbom.Component{
			{
				Type:   "cryptographic-asset",
				BOMRef: fmt.Sprintf("crypto/algorithm/%s@%s", res.Selected, res.Target),
				Name:   res.Selected,
				CryptoProperties: &cbom.CryptoProperties{
					AssetType: "algorithm",
					AlgorithmProperties: &cbom.AlgorithmProperties{
						Primitive: "kem",
					},
				},
				Properties: []cbom.Property{
					{Name: "pqc-scout:protocol", Value: "ssh"},
					{Name: "pqc-scout:ssh-banner", Value: res.Banner},
					{Name: "pqc-scout:quantum-risk", Value: res.Risk},
				},
			},
		},
	}
}
