package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testToken = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ0ZXN0In0.c2ln"

func TestProofBindsOIDCTokenToChallengeAndEphemeralKey(t *testing.T) {
	challenge := strings.Repeat("ab", 32)
	var gotAudience, gotNonce string
	p, err := newProbe(func(_ context.Context, audience, nonce string) (string, error) {
		gotAudience, gotNonce = audience, nonce
		return testToken, nil
	})
	if err != nil {
		t.Fatal("newProbe failed")
	}
	response := httptest.NewRecorder()
	p.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/proof?challenge="+challenge, nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	var body proofResponse
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if gotAudience != audience {
		t.Fatalf("audience = %q, want fixed audience", gotAudience)
	}
	challengeBytes, _ := hex.DecodeString(challenge)
	publicKey, err := hex.DecodeString(body.PublicKey)
	if err != nil || len(publicKey) != ed25519.PublicKeySize || body.PublicKey != strings.ToLower(body.PublicKey) {
		t.Fatal("public_key must be 32-byte lowercase hex")
	}
	input := append([]byte("TIMP-CS-PROBE-V1\x00"), challengeBytes...)
	input = append(input, publicKey...)
	wantNonce := sha256.Sum256(input)
	if gotNonce != hex.EncodeToString(wantNonce[:]) {
		t.Fatal("attestation nonce did not bind domain, challenge and public key")
	}
	if body.Token != testToken {
		t.Fatal("response did not preserve the attestation token")
	}
	signature, err := hex.DecodeString(body.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize || body.Signature != strings.ToLower(body.Signature) {
		t.Fatal("signature must be 64-byte lowercase hex")
	}
	if !ed25519.Verify(ed25519.PublicKey(publicKey), []byte(testToken), signature) {
		t.Fatal("signature does not verify over raw token bytes")
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("proof response must not be cached")
	}
}

func TestProofUsesDifferentInMemoryKeyPerProcess(t *testing.T) {
	issuer := func(context.Context, string, string) (string, error) { return testToken, nil }
	first, err := newProbe(issuer)
	if err != nil {
		t.Fatal("first newProbe failed")
	}
	second, err := newProbe(issuer)
	if err != nil {
		t.Fatal("second newProbe failed")
	}
	if string(first.privateKey) == string(second.privateKey) {
		t.Fatal("separate processes must not reuse the ephemeral signing key")
	}
}

func TestProofRejectsInvalidChallengeAndQueryShape(t *testing.T) {
	calls := 0
	p, err := newProbe(func(context.Context, string, string) (string, error) {
		calls++
		return testToken, nil
	})
	if err != nil {
		t.Fatal("newProbe failed")
	}
	tests := []struct{ name, target string }{
		{"missing", "/proof"},
		{"short", "/proof?challenge=" + strings.Repeat("a", 62)},
		{"uppercase", "/proof?challenge=" + strings.Repeat("A", 64)},
		{"non-hex", "/proof?challenge=" + strings.Repeat("g", 64)},
		{"duplicate", "/proof?challenge=" + strings.Repeat("a", 64) + "&challenge=" + strings.Repeat("b", 64)},
		{"extra", "/proof?challenge=" + strings.Repeat("a", 64) + "&audience=other"},
		{"wrong path", "/token?challenge=" + strings.Repeat("a", 64)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			p.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.target, nil))
			if response.Code < 400 || response.Code >= 500 {
				t.Fatalf("status = %d, want client error", response.Code)
			}
		})
	}
	request := httptest.NewRequest(http.MethodGet, "/proof?challenge="+strings.Repeat("a", 64), strings.NewReader("x"))
	response := httptest.NewRecorder()
	p.ServeHTTP(response, request)
	if response.Code < 400 || response.Code >= 500 {
		t.Fatalf("body-bearing GET status = %d, want client error", response.Code)
	}
	if calls != 0 {
		t.Fatalf("attestation issuer called %d times for invalid requests", calls)
	}
	response = httptest.NewRecorder()
	p.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/proof?challenge="+strings.Repeat("a", 64), nil))
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", response.Code)
	}
}

func TestProofReturnsGenericErrorWithoutLeakingIssuerDetails(t *testing.T) {
	secret := "private-attestation-error-token"
	p, err := newProbe(func(context.Context, string, string) (string, error) {
		return "", errors.New(secret)
	})
	if err != nil {
		t.Fatal("newProbe failed")
	}
	response := httptest.NewRecorder()
	p.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/proof?challenge="+strings.Repeat("0", 64), nil))
	if response.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", response.Code)
	}
	if strings.Contains(response.Body.String(), secret) {
		t.Fatal("internal issuer error leaked in response")
	}
}

func TestAttestationClientUsesGoogleSocketProtocol(t *testing.T) {
	socket := testSocketPath(t)
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("listen on test socket: %v", err)
	}
	defer listener.Close()
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/token" || r.Host != "localhost" {
			t.Errorf("unexpected launcher request %s %s host=%q", r.Method, r.URL.Path, r.Host)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("content type = %q", r.Header.Get("Content-Type"))
		}
		var body struct {
			Audience  string   `json:"audience"`
			TokenType string   `json:"token_type"`
			Nonces    []string `json:"nonces"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode launcher request: %v", err)
		}
		if body.Audience != audience || body.TokenType != "OIDC" || len(body.Nonces) != 1 || body.Nonces[0] != strings.Repeat("a", 64) {
			t.Errorf("unexpected launcher request fields")
		}
		_, _ = w.Write([]byte(testToken))
	})}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	token, err := requestAttestationToken(ctx, socket, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal("requestAttestationToken failed")
	}
	if token != testToken {
		t.Fatal("attestation client did not return raw OIDC token")
	}
}

func TestAttestationClientRejectsOversizedResponse(t *testing.T) {
	socket := testSocketPath(t)
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("listen on test socket: %v", err)
	}
	defer listener.Close()
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", maxTokenBytes+1)))
	})}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := requestAttestationToken(ctx, socket, strings.Repeat("a", 64)); err == nil {
		t.Fatal("oversized launcher response accepted")
	}
}

func testSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "csp-")
	if err != nil {
		t.Fatalf("create short socket directory: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "s.sock")
}

func TestServerTimeoutSettingsAreBounded(t *testing.T) {
	server := newHTTPServer(nil)
	if server.ReadHeaderTimeout <= 0 || server.WriteTimeout <= 0 || server.IdleTimeout <= 0 || server.MaxHeaderBytes <= 0 {
		t.Fatal("HTTP server limits must be set")
	}
}

func TestRequestDeadlineBoundsTokenIssuer(t *testing.T) {
	deadlineSeen := false
	p, err := newProbe(func(ctx context.Context, _, _ string) (string, error) {
		_, deadlineSeen = ctx.Deadline()
		return "", errors.New("failure")
	})
	if err != nil {
		t.Fatal("newProbe failed")
	}
	response := httptest.NewRecorder()
	p.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/proof?challenge="+strings.Repeat("0", 64), nil))
	if !deadlineSeen {
		t.Fatal("token issuer context has no deadline")
	}
}
