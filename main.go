package main

import (
	"flag"
	"fmt"
	"os"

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

	flag.Parse()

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
		var (
			summary scanner.Summary
			err     error
		)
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
