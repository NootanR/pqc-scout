package cbom

type Report struct {
	BOMFormat        string      `json:"bomFormat"`
	SpecVersion      string      `json:"specVersion"`
	Target           string      `json:"target"`
	Timestamp        string      `json:"timestamp"`
	TLSVersion       string      `json:"tlsVersion"`
	CipherSuite      string      `json:"cipherSuite"`
	KeyExchange      string      `json:"keyExchange"`
	IsQuantumSafeKEX bool        `json:"isQuantumSafeKex"`
	QuantumRisk      string      `json:"quantumRisk"`
	Certificate      CertDetails `json:"certificate"`
}

type CertDetails struct {
	Subject            string `json:"subject"`
	Issuer             string `json:"issuer"`
	PublicKeyAlgorithm string `json:"publicKeyAlgorithm"`
	KeySize            int    `json:"keySize,omitempty"`
	SignatureAlgorithm string `json:"signatureAlgorithm"`
	NotAfter           string `json:"notAfter"`
}

/*func Write(path string, report Report) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}*/
