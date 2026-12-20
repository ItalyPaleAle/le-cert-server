package certmanager

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
)

// fakeACME is a minimal ACME server that implements the account endpoints used by the account key rollover: newNonce, newAccount and keyChange
// It tracks which key is bound to which account, but does not verify JWS signatures or nonces
type fakeACME struct {
	t   *testing.T
	srv *httptest.Server

	lock sync.Mutex
	// Account URL, keyed by the canonical JSON of the public JWK bound to it
	accounts   map[string]string
	nextID     int
	nonce      int
	keyChanges int

	// When true, a key change is applied but the connection is closed before the response is sent, as if the response was lost
	dropKeyChangeResponse bool
}

func newFakeACME(t *testing.T) *fakeACME {
	t.Helper()

	f := &fakeACME{
		t:        t,
		accounts: map[string]string{},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /directory", f.handleDirectory)
	mux.HandleFunc("HEAD /nonce", f.handleNonce)
	mux.HandleFunc("GET /nonce", f.handleNonce)
	mux.HandleFunc("POST /new-account", f.handleNewAccount)
	mux.HandleFunc("POST /key-change", f.handleKeyChange)

	f.srv = httptest.NewTLSServer(mux)
	t.Cleanup(f.srv.Close)

	return f
}

// Client returns an HTTP client that trusts the server's certificate
func (f *fakeACME) Client() *http.Client {
	return f.srv.Client()
}

// DirectoryURL returns the URL of the ACME directory
func (f *fakeACME) DirectoryURL() string {
	return f.srv.URL + "/directory"
}

// AccountCount returns the number of accounts
func (f *fakeACME) AccountCount() int {
	f.lock.Lock()
	defer f.lock.Unlock()

	return len(f.accounts)
}

// KeyChanges returns the number of key changes that were applied
func (f *fakeACME) KeyChanges() int {
	f.lock.Lock()
	defer f.lock.Unlock()

	return f.keyChanges
}

// SetDropKeyChangeResponse sets whether key change responses are dropped
func (f *fakeACME) SetDropKeyChangeResponse(drop bool) {
	f.lock.Lock()
	defer f.lock.Unlock()

	f.dropKeyChangeResponse = drop
}

// canonicalJSON re-encodes a JSON object with sorted keys, so equal JWKs compare equal as strings
func canonicalJSON(raw []byte) (string, error) {
	var m map[string]any
	err := json.Unmarshal(raw, &m)
	if err != nil {
		return "", fmt.Errorf("invalid JSON object: %w", err)
	}

	enc, err := json.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("failed to encode JSON object: %w", err)
	}
	return string(enc), nil
}

// flattenedJWS is a JWS in the flattened JSON serialization, which is what ACME clients send
type flattenedJWS struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
}

// jwsHeader holds the protected header fields of a JWS that the fake server reads
type jwsHeader struct {
	JWK json.RawMessage `json:"jwk"`
	KID string          `json:"kid"`
}

// decodeJWS returns the protected header and the payload of a flattened JWS
func decodeJWS(raw []byte) (jwsHeader, []byte, error) {
	var msg flattenedJWS
	err := json.Unmarshal(raw, &msg)
	if err != nil {
		return jwsHeader{}, nil, fmt.Errorf("invalid JWS: %w", err)
	}

	headerJSON, err := base64.RawURLEncoding.DecodeString(msg.Protected)
	if err != nil {
		return jwsHeader{}, nil, fmt.Errorf("invalid JWS protected header: %w", err)
	}
	var header jwsHeader
	err = json.Unmarshal(headerJSON, &header)
	if err != nil {
		return jwsHeader{}, nil, fmt.Errorf("invalid JWS protected header: %w", err)
	}

	payload, err := base64.RawURLEncoding.DecodeString(msg.Payload)
	if err != nil {
		return jwsHeader{}, nil, fmt.Errorf("invalid JWS payload: %w", err)
	}

	return header, payload, nil
}

// badRequest fails the test with a request the fake server can't handle, and responds with an error
// Handlers run outside the test goroutine, so they report failures with Errorf rather than require
func (f *fakeACME) badRequest(w http.ResponseWriter, err error) {
	f.t.Errorf("fake ACME server received an invalid request: %v", err)
	http.Error(w, err.Error(), http.StatusBadRequest)
}

func (f *fakeACME) writeNonce(w http.ResponseWriter) {
	f.lock.Lock()
	f.nonce++
	nonce := "nonce-" + strconv.Itoa(f.nonce)
	f.lock.Unlock()

	w.Header().Set("Replay-Nonce", nonce)
	w.Header().Set("Cache-Control", "no-store")
}

func (f *fakeACME) writeJSON(w http.ResponseWriter, status int, body map[string]string) {
	f.writeNonce(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	err := json.NewEncoder(w).Encode(body)
	if err != nil {
		f.t.Errorf("fake ACME server failed to write a response: %v", err)
	}
}

// acmeProblem is an ACME error response
type acmeProblem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

func (f *fakeACME) writeProblem(w http.ResponseWriter, status int, problemType string, detail string) {
	f.writeNonce(w)
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	err := json.NewEncoder(w).Encode(acmeProblem{
		Type:   problemType,
		Detail: detail,
		Status: status,
	})
	if err != nil {
		f.t.Errorf("fake ACME server failed to write a response: %v", err)
	}
}

func (f *fakeACME) handleDirectory(w http.ResponseWriter, r *http.Request) {
	base := f.srv.URL
	f.writeJSON(w, http.StatusOK, map[string]string{
		"newNonce":   base + "/nonce",
		"newAccount": base + "/new-account",
		"newOrder":   base + "/new-order",
		"revokeCert": base + "/revoke-cert",
		"keyChange":  base + "/key-change",
	})
}

func (f *fakeACME) handleNonce(w http.ResponseWriter, r *http.Request) {
	f.writeNonce(w)
	w.WriteHeader(http.StatusOK)
}

func (f *fakeACME) handleNewAccount(w http.ResponseWriter, r *http.Request) {
	var body json.RawMessage
	err := json.NewDecoder(r.Body).Decode(&body)
	if err != nil {
		f.badRequest(w, err)
		return
	}

	header, payload, err := decodeJWS(body)
	if err != nil {
		f.badRequest(w, err)
		return
	}
	if len(header.JWK) == 0 {
		f.badRequest(w, errors.New("newAccount must be signed with an embedded JWK"))
		return
	}

	var req struct {
		OnlyReturnExisting bool `json:"onlyReturnExisting"`
	}
	err = json.Unmarshal(payload, &req)
	if err != nil {
		f.badRequest(w, err)
		return
	}

	key, err := canonicalJSON(header.JWK)
	if err != nil {
		f.badRequest(w, err)
		return
	}

	f.lock.Lock()
	accountURL, ok := f.accounts[key]
	status := http.StatusOK
	if !ok && !req.OnlyReturnExisting {
		f.nextID++
		accountURL = f.srv.URL + "/acct/" + strconv.Itoa(f.nextID)
		f.accounts[key] = accountURL
		ok = true
		status = http.StatusCreated
	}
	f.lock.Unlock()

	if !ok {
		f.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:accountDoesNotExist", "No account exists with the provided key")
		return
	}

	w.Header().Set("Location", accountURL)
	f.writeJSON(w, status, map[string]string{"status": "valid"})
}

func (f *fakeACME) handleKeyChange(w http.ResponseWriter, r *http.Request) {
	var body json.RawMessage
	err := json.NewDecoder(r.Body).Decode(&body)
	if err != nil {
		f.badRequest(w, err)
		return
	}

	// The outer JWS is signed by the current key and identifies the account with "kid"
	outer, innerRaw, err := decodeJWS(body)
	if err != nil {
		f.badRequest(w, err)
		return
	}
	if outer.KID == "" {
		f.badRequest(w, errors.New("keyChange must be signed with the account URL as kid"))
		return
	}

	// The inner JWS is signed by the new key, which it embeds, and its payload names the account and the old key
	inner, innerPayload, err := decodeJWS(innerRaw)
	if err != nil {
		f.badRequest(w, err)
		return
	}
	if len(inner.JWK) == 0 {
		f.badRequest(w, errors.New("the inner keyChange JWS must embed the new key"))
		return
	}

	var kc struct {
		Account string          `json:"account"`
		OldKey  json.RawMessage `json:"oldKey"`
	}
	err = json.Unmarshal(innerPayload, &kc)
	if err != nil {
		f.badRequest(w, err)
		return
	}

	oldKey, err := canonicalJSON(kc.OldKey)
	if err != nil {
		f.badRequest(w, err)
		return
	}
	newKey, err := canonicalJSON(inner.JWK)
	if err != nil {
		f.badRequest(w, err)
		return
	}

	f.lock.Lock()
	boundURL, ok := f.accounts[oldKey]
	if !ok || boundURL != outer.KID || kc.Account != outer.KID {
		f.lock.Unlock()
		f.writeProblem(w, http.StatusUnauthorized, "urn:ietf:params:acme:error:unauthorized", "The old key is not bound to the account")
		return
	}
	delete(f.accounts, oldKey)
	f.accounts[newKey] = boundURL
	f.keyChanges++
	drop := f.dropKeyChangeResponse
	f.lock.Unlock()

	if drop {
		// Close the connection without a response, after the change was applied
		hj, ok := w.(http.Hijacker)
		if !ok {
			f.badRequest(w, errors.New("the response writer does not support hijacking"))
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			f.t.Errorf("failed to hijack the connection: %v", err)
			return
		}
		_ = conn.Close()
		return
	}

	f.writeJSON(w, http.StatusOK, map[string]string{"status": "valid"})
}
