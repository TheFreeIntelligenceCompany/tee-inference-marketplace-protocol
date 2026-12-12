package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	listenAddress       = ":22"
	teeserverSocket     = "/run/container_launcher/teeserver.sock"
	attestationURL      = "http://localhost/v1/token"
	audience            = "https://timp.invalid/gcp-cs-probe/v1"
	nonceDomain         = "TIMP-CS-PROBE-V1"
	maxTokenBytes       = 64 * 1024
	tokenRequestTimeout = 15 * time.Second
)

var errAttestationUnavailable = errors.New("attestation unavailable")

type tokenIssuer func(context.Context, string, string) (string, error)

type probe struct {
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
	issuer     tokenIssuer
	active     chan struct{}
}

type proofResponse struct {
	Token     string `json:"token"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
}

type googleTokenRequest struct {
	Audience  string   `json:"audience"`
	TokenType string   `json:"token_type"`
	Nonces    []string `json:"nonces"`
}

func newProbe(issuer tokenIssuer) (*probe, error) {
	if issuer == nil {
		return nil, errors.New("missing attestation issuer")
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errors.New("cannot initialize signing key")
	}
	return &probe{
		privateKey: privateKey,
		publicKey:  publicKey,
		issuer:     issuer,
		active:     make(chan struct{}, 1),
	}, nil
}

func (p *probe) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path != "/proof" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	challenge, ok := parseChallenge(r)
	if !ok {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	select {
	case p.active <- struct{}{}:
		defer func() { <-p.active }()
	default:
		http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
		return
	}

	message := make([]byte, 0, len(nonceDomain)+1+len(challenge)+len(p.publicKey))
	message = append(message, nonceDomain...)
	message = append(message, 0)
	message = append(message, challenge[:]...)
	message = append(message, p.publicKey...)
	nonce := sha256.Sum256(message)

	ctx, cancel := context.WithTimeout(r.Context(), tokenRequestTimeout)
	defer cancel()
	token, err := p.issuer(ctx, audience, hex.EncodeToString(nonce[:]))
	if err != nil || !validLauncherToken(token, hex.EncodeToString(nonce[:])) {
		http.Error(w, "attestation unavailable", http.StatusBadGateway)
		return
	}
	signature := ed25519.Sign(p.privateKey, []byte(token))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(proofResponse{
		Token:     token,
		PublicKey: hex.EncodeToString(p.publicKey),
		Signature: hex.EncodeToString(signature),
	})
}

func parseChallenge(r *http.Request) ([32]byte, bool) {
	var challenge [32]byte
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		return challenge, false
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(values) != 1 || len(values["challenge"]) != 1 {
		return challenge, false
	}
	encoded := values["challenge"][0]
	if len(encoded) != 64 || r.URL.RawQuery != "challenge="+encoded {
		return challenge, false
	}
	for _, c := range encoded {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return challenge, false
		}
	}
	decoded, err := hex.DecodeString(encoded)
	if err != nil || len(decoded) != len(challenge) {
		return challenge, false
	}
	copy(challenge[:], decoded)
	return challenge, true
}

func validOIDCToken(token string) bool {
	if len(token) == 0 || len(token) > maxTokenBytes || strings.Count(token, ".") != 2 {
		return false
	}
	parts := strings.Split(token, ".")
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, c := range part {
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
				(c >= '0' && c <= '9') || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func validLauncherToken(token, expectedNonce string) bool {
	if !validOIDCToken(token) {
		return false
	}
	parts := strings.Split(token, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(payload) > maxTokenBytes {
		return false
	}
	claims, ok := decodeUniqueJSONObject(payload)
	if !ok {
		return false
	}
	var issuer, tokenAudience string
	if json.Unmarshal(claims["iss"], &issuer) != nil || issuer != "https://confidentialcomputing.googleapis.com" {
		return false
	}
	if json.Unmarshal(claims["aud"], &tokenAudience) != nil || tokenAudience != audience {
		return false
	}
	var nonce string
	if json.Unmarshal(claims["eat_nonce"], &nonce) == nil {
		return nonce == expectedNonce
	}
	var nonces []string
	if json.Unmarshal(claims["eat_nonce"], &nonces) != nil || len(nonces) != 1 {
		return false
	}
	return nonces[0] == expectedNonce
}

func decodeUniqueJSONObject(data []byte) (map[string]json.RawMessage, bool) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return nil, false
		}
		key, ok := keyToken.(string)
		if !ok {
			return nil, false
		}
		if _, duplicate := fields[key]; duplicate {
			return nil, false
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, false
		}
		fields[key] = value
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') {
		return nil, false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	return fields, true
}

func requestAttestationToken(ctx context.Context, socketPath, nonce string) (string, error) {
	body, err := json.Marshal(googleTokenRequest{
		Audience:  audience,
		TokenType: "OIDC",
		Nonces:    []string{nonce},
	})
	if err != nil {
		return "", errAttestationUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, attestationURL, strings.NewReader(string(body)))
	if err != nil {
		return "", errAttestationUnavailable
	}
	request.Header.Set("Content-Type", "application/json")
	transport := &http.Transport{
		Proxy:                 nil,
		DisableKeepAlives:     true,
		DisableCompression:    true,
		ResponseHeaderTimeout: 12 * time.Second,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			dialer := net.Dialer{Timeout: 2 * time.Second}
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   tokenRequestTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(request)
	if err != nil {
		return "", errAttestationUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || (response.ContentLength > maxTokenBytes) {
		return "", errAttestationUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxTokenBytes+1))
	if err != nil || len(data) > maxTokenBytes {
		return "", errAttestationUnavailable
	}
	token := strings.TrimSpace(string(data))
	if !validOIDCToken(token) {
		return "", errAttestationUnavailable
	}
	return token, nil
}

func newHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              listenAddress,
		Handler:           handler,
		ReadHeaderTimeout: 12 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    4 * 1024,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
}

func main() {
	instance, err := newProbe(func(ctx context.Context, _, nonce string) (string, error) {
		return requestAttestationToken(ctx, teeserverSocket, nonce)
	})
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "gcp_cs_probe_startup_failure")
		os.Exit(1)
	}
	if err := newHTTPServer(instance).ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		_, _ = fmt.Fprintln(os.Stderr, "gcp_cs_probe_startup_failure")
		os.Exit(1)
	}
}
