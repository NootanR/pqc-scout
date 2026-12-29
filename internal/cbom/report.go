package cbom

import (
	"encoding/json"
	"os"
)

type BOM struct {
	BOMFormat   string      `json:"bomFormat"`
	SpecVersion string      `json:"specVersion"`
	Version     int         `json:"version"`
	Metadata    Metadata    `json:"metadata"`
	Components  []Component `json:"components"`
}

type Metadata struct {
	Timestamp string `json:"timestamp"`
	Tools     []Tool `json:"tools,omitempty"`
}

type Tool struct {
	Vendor  string `json:"vendor,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Component struct {
	Type             string            `json:"type"`
	BOMRef           string            `json:"bom-ref"`
	Name             string            `json:"name"`
	Description      string            `json:"description,omitempty"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties,omitempty"`
	Properties       []Property        `json:"properties,omitempty"`
}

type CryptoProperties struct {
	AssetType             string                 `json:"assetType"`
	AlgorithmProperties   *AlgorithmProperties   `json:"algorithmProperties,omitempty"`
	CertificateProperties *CertificateProperties `json:"certificateProperties,omitempty"`
	ProtocolProperties    *ProtocolProperties    `json:"protocolProperties,omitempty"`
}

type AlgorithmProperties struct {
	Primitive              string `json:"primitive,omitempty"`
	ParameterSetIdentifier string `json:"parameterSetIdentifier,omitempty"`
	Mode                   string `json:"mode,omitempty"`
	NISTQuantumSecurity    int    `json:"nistQuantumSecurityLevel,omitempty"`
}

type CertificateProperties struct {
	SubjectName        string `json:"subjectName,omitempty"`
	IssuerName         string `json:"issuerName,omitempty"`
	NotValidAfter      string `json:"notValidAfter,omitempty"`
	SignatureAlgorithm string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKey   string `json:"subjectPublicKeyRef,omitempty"`
}

type ProtocolProperties struct {
	Type         string        `json:"type"`
	Version      string        `json:"version"`
	CipherSuites []CipherSuite `json:"cipherSuites,omitempty"`
}

type CipherSuite struct {
	Name        string   `json:"name"`
	Identifiers []string `json:"identifiers,omitempty"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func Write(path string, bom BOM) error {
	data, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}
