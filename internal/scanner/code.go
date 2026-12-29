package scanner

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"pqc-scout/internal/cbom"
)

type rule struct {
	name      string
	primitive string
	pattern   *regexp.Regexp
	risk      string
	note      string
}

var codeRules = []rule{
	{
		name:      "RSA-Usage",
		primitive: "signature",
		pattern:   regexp.MustCompile(`(?i)\b(rsa\.GenerateKey|RSA_generate_key|KeyPairGenerator\.getInstance\(["']RSA["']\)|crypto\.generateKeyPair.*['"]rsa['"])\b`),
		risk:      "HIGH",
		note:      "Classical RSA key generation or usage (quantum-vulnerable)",
	},
	{
		name:      "ECC-ECDSA-Usage",
		primitive: "signature",
		pattern:   regexp.MustCompile(`(?i)\b(ecdsa\.GenerateKey|ECDSA|secp256r1|prime256v1|P-256|P-384)\b`),
		risk:      "HIGH",
		note:      "Classical elliptic-curve cryptography (quantum-vulnerable)",
	},
	{
		name:      "Weak-Hash-MD5-SHA1",
		primitive: "hash",
		pattern:   regexp.MustCompile(`(?i)\b(md5\.New|md5\.Sum|sha1\.New|sha1\.Sum|hashlib\.md5|hashlib\.sha1|MessageDigest\.getInstance\(["'](MD5|SHA-1)["']\))\b`),
		risk:      "MEDIUM",
		note:      "Deprecated classical hash function (collision-vulnerable)",
	},
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true,
}

var scanExts = map[string]bool{
	".go": true, ".py": true, ".js": true, ".ts": true, ".java": true,
	".kt": true, ".cs": true, ".rb": true, ".rs": true, ".c": true, ".cpp": true, ".h": true,
}

type CodeFinding struct {
	Rule string
	File string
	Line int
	Risk string
}

func ScanCode(root string) (cbom.BOM, []CodeFinding, error) {
	var (
		components []cbom.Component
		findings   []CodeFinding
	)

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !scanExts[strings.ToLower(filepath.Ext(path))] {
			return nil
		}

		f, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer f.Close()

		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)

		sc := bufio.NewScanner(f)
		lineNum := 0
		for sc.Scan() {
			lineNum++
			line := sc.Text()
			for _, r := range codeRules {
				if r.pattern.MatchString(line) {
					ref := fmt.Sprintf("crypto/code/%s@%s:%d", r.name, rel, lineNum)
					components = append(components, cbom.Component{
						Type:        "cryptographic-asset",
						BOMRef:      ref,
						Name:        r.name,
						Description: r.note,
						CryptoProperties: &cbom.CryptoProperties{
							AssetType: "algorithm",
							AlgorithmProperties: &cbom.AlgorithmProperties{
								Primitive:           r.primitive,
								NISTQuantumSecurity: 0,
							},
						},
						Properties: []cbom.Property{
							{Name: "pqc-scout:source-file", Value: rel},
							{Name: "pqc-scout:line", Value: fmt.Sprintf("%d", lineNum)},
							{Name: "pqc-scout:quantum-risk", Value: r.risk},
						},
					})
					findings = append(findings, CodeFinding{
						Rule: r.name,
						File: rel,
						Line: lineNum,
						Risk: r.risk,
					})
				}
			}
		}
		return nil
	})
	if err != nil {
		return cbom.BOM{}, nil, err
	}

	bom := cbom.BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
		Metadata: cbom.Metadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: []cbom.Tool{
				{Vendor: "pqc-scout", Name: "pqc-scout", Version: "0.2.0"},
			},
		},
		Components: components,
	}
	return bom, findings, nil
}
