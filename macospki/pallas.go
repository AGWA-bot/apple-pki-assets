package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"
)

// Asset is one entry of a Pallas response. Only the fields this program acts
// on are decoded; the complete response is kept in Response.Raw.
type Asset struct {
	AssetType            string `json:"AssetType"`
	AssetSpecifier       string `json:"AssetSpecifier"`
	Build                string `json:"Build"`
	BaseURL              string `json:"__BaseURL"`
	RelativePath         string `json:"__RelativePath"`
	DownloadSize         int64  `json:"_DownloadSize"`
	Measurement          []byte `json:"_Measurement"` // base64 in JSON
	MeasurementAlgorithm string `json:"_MeasurementAlgorithm"`
	CompressionAlgorithm string `json:"_CompressionAlgorithm"`
	ArchiveDecryptionKey []byte `json:"ArchiveDecryptionKey"` // base64 in JSON
}

// URL is where the asset archive can be downloaded from.
func (a Asset) URL() string { return a.BaseURL + a.RelativePath }

// Response is the verified payload of a Pallas reply.
type Response struct {
	Nonce       string  `json:"Nonce"`
	PostingDate string  `json:"PostingDate"`
	Assets      []Asset `json:"Assets"`
	Message     string  `json:"Message"` // set on errors

	Raw []byte `json:"-"` // the payload JSON exactly as signed
}

// PallasClient queries Apple's Pallas asset server.
type PallasClient struct {
	URL  string
	HTTP *http.Client

	signerRoots *x509.CertPool
}

// NewPallasClient returns a client that trusts only Apple's roots: Apple Root
// CA for the TLS connection and Apple Root CA - G3 for response signatures.
func NewPallasClient(url string) *PallasClient {
	tlsRoots := x509.NewCertPool()
	if !tlsRoots.AppendCertsFromPEM([]byte(appleRootCA)) {
		panic("bad embedded Apple Root CA")
	}
	signerRoots := x509.NewCertPool()
	if !signerRoots.AppendCertsFromPEM([]byte(appleRootCAG3)) {
		panic("bad embedded Apple Root CA - G3")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: tlsRoots, MinVersion: tls.VersionTLS12}
	return &PallasClient{
		URL:         url,
		HTTP:        &http.Client{Transport: tr, Timeout: 60 * time.Second},
		signerRoots: signerRoots,
	}
}

// Query asks Pallas for the assets of one type that are currently offered to
// an audience, and returns the response once its signature has been verified.
func (c *PallasClient) Query(ctx context.Context, assetType, audience string) (*Response, error) {
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, err
	}
	nonce := hex.EncodeToString(nonceBytes)

	body, err := json.Marshal(map[string]any{
		"ClientVersion": 2,
		"AssetType":     assetType,
		"AssetAudience": audience,
		// Selects the signing chain the server uses; this is the value
		// current Apple clients send.
		"CertIssuanceDay": "2023-12-10",
		"Nonce":           nonce,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	token, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}

	// Errors are signed JWS documents too, so decode before judging the status.
	payload, err := c.verifyJWS(strings.TrimSpace(string(token)))
	if err != nil {
		return nil, fmt.Errorf("HTTP %s: invalid response: %w", resp.Status, err)
	}
	r := &Response{Raw: payload}
	if err := json.Unmarshal(payload, r); err != nil {
		return nil, fmt.Errorf("decoding response payload: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		if r.Message != "" {
			return nil, fmt.Errorf("HTTP %s: %s", resp.Status, r.Message)
		}
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	if r.Nonce != nonce {
		return nil, errors.New("response nonce does not match the request (possible replay)")
	}
	return r, nil
}

// verifyJWS checks a compact ES256 JWS whose signing certificate chain is
// carried in the x5c header and must lead to Apple Root CA - G3. It returns
// the payload.
func (c *PallasClient) verifyJWS(token string) ([]byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a compact JWS")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[0], "="))
	if err != nil {
		return nil, fmt.Errorf("JWS header: %w", err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil, fmt.Errorf("JWS payload: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[2], "="))
	if err != nil {
		return nil, fmt.Errorf("JWS signature: %w", err)
	}

	var header struct {
		Alg string   `json:"alg"`
		X5c [][]byte `json:"x5c"` // standard base64 DER, leaf first
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, fmt.Errorf("JWS header: %w", err)
	}
	if header.Alg != "ES256" {
		return nil, fmt.Errorf("unexpected JWS algorithm %q", header.Alg)
	}
	if len(header.X5c) == 0 {
		return nil, errors.New("JWS has no certificate chain")
	}

	leaf, err := x509.ParseCertificate(header.X5c[0])
	if err != nil {
		return nil, fmt.Errorf("JWS signing certificate: %w", err)
	}
	intermediates := x509.NewCertPool()
	for _, der := range header.X5c[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("JWS intermediate certificate: %w", err)
		}
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         c.signerRoots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("JWS signing certificate: %w", err)
	}
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, errors.New("JWS signing certificate is not valid for signatures")
	}
	// The chain alone would accept anything Apple Root CA - G3 has issued.
	if !strings.HasPrefix(leaf.Subject.CommonName, "Pallas ") {
		return nil, fmt.Errorf("JWS signed by %q, which is not a Pallas certificate", leaf.Subject.CommonName)
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("JWS signing key is not ECDSA")
	}

	// RFC 7515 specifies a raw r||s signature, but Pallas sends ASN.1 DER.
	// Accept either.
	var r, s *big.Int
	var der struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(sig, &der); err == nil && len(rest) == 0 {
		r, s = der.R, der.S
	} else if len(sig) == 64 {
		r, s = new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	} else {
		return nil, errors.New("malformed JWS signature")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return nil, errors.New("JWS signature verification failed")
	}
	return payload, nil
}
