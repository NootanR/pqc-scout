package scanner

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"pqc-scout/internal/cbom"
)

func ReadTargets(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open targets file: %w", err)
	}
	defer f.Close()

	var targets []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		targets = append(targets, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return targets, nil
}

func ScanBatch(targets []string, port string, workers int) (cbom.BOM, []string) {
	if workers <= 0 {
		workers = 5
	}

	jobs := make(chan string, len(targets))
	for _, t := range targets {
		jobs <- t
	}
	close(jobs)

	var (
		mu         sync.Mutex
		components []cbom.Component
		errs       []string
		wg         sync.WaitGroup
	)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				b, _, err := ScanTLS(target, port, false)
				mu.Lock()
				if err != nil {
					errs = append(errs, fmt.Sprintf("%s: %v", target, err))
				} else {
					components = append(components, b.Components...)
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	merged := cbom.BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
		Metadata: cbom.Metadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: []cbom.Tool{
				{Vendor: "pqc-scout", Name: "pqc-scout", Version: "0.1.0"},
			},
		},
		Components: components,
	}
	return merged, errs
}
