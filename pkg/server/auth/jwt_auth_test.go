package auth

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockRoundTripper is a custom HTTP RoundTripper for mocking HTTP responses
type mockRoundTripper struct {
	handler func(req *http.Request) (*http.Response, error)
}

func (m *mockRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if m.handler != nil {
		return m.handler(req)
	}
	return &http.Response{
		StatusCode: http.StatusNotFound,
		Body:       io.NopCloser(strings.NewReader("Not Found")),
	}, nil
}

// Helper function to create a test RSA key pair
func generateTestKeyPair(t *testing.T) (*rsa.PrivateKey, *rsa.PublicKey) {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return privateKey, &privateKey.PublicKey
}

// Helper function to create a JWK Set with a test key
func createTestJWKS(t *testing.T, kid string, publicKey *rsa.PublicKey) jwk.Set {
	t.Helper()

	key, err := jwk.Import[jwk.Key](publicKey)
	require.NoError(t, err)

	err = key.Set(jwk.KeyIDKey, kid)
	require.NoError(t, err)
	err = key.Set(jwk.AlgorithmKey, jwa.RS256())
	require.NoError(t, err)
	err = key.Set(jwk.KeyUsageKey, "sig")
	require.NoError(t, err)

	set := jwk.NewSet()
	err = set.AddKey(key)
	require.NoError(t, err)

	return set
}

// Helper function to create a signed JWT token
func createTestToken(t *testing.T, privateKey *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()

	token := jwt.New()
	var err error

	// Set standard claims
	iss, ok := claims["iss"].(string)
	if ok {
		err = token.Set(jwt.IssuerKey, iss)
		require.NoError(t, err)
	}
	sub, ok := claims["sub"].(string)
	if ok {
		err = token.Set(jwt.SubjectKey, sub)
		require.NoError(t, err)
	}
	aud, ok := claims["aud"]
	if ok {
		err = token.Set(jwt.AudienceKey, aud)
		require.NoError(t, err)
	}

	// Set expiration (1 hour from now)
	err = token.Set(jwt.ExpirationKey, time.Now().Add(time.Hour))
	require.NoError(t, err)

	// Set issued at
	err = token.Set(jwt.IssuedAtKey, time.Now())
	require.NoError(t, err)

	// Set custom claims
	for k, v := range claims {
		if k != "iss" && k != "sub" && k != "aud" {
			err = token.Set(k, v)
			require.NoError(t, err)
		}
	}

	// Sign the token with the kid in the header
	hdrs := jws.NewHeaders()
	err = hdrs.Set(jws.KeyIDKey, kid)
	require.NoError(t, err)

	signedToken, err := jwt.Sign(token, jwt.WithKey(jwa.RS256(), privateKey, jws.WithProtectedHeaders(hdrs)))
	require.NoError(t, err)

	return string(signedToken)
}

func TestAuthenticatorMiddleware(t *testing.T) {
	const (
		issuerURL = "https://auth.example.com"
		audience  = "test-audience"
		kid       = "test-key-1"
	)
	requiredScopes := []string{"read"}

	// Generate test keys
	privateKey, publicKey := generateTestKeyPair(t)
	jwks := createTestJWKS(t, kid, publicKey)

	// Marshal JWKS to JSON
	jwksJSON, err := json.Marshal(jwks)
	require.NoError(t, err)

	// Create mock responses
	discoveryResponse := OIDCDiscovery{
		Issuer:  issuerURL,
		JWKSURI: issuerURL + "/.well-known/jwks.json",
	}
	discoveryJSON, err := json.Marshal(discoveryResponse)
	require.NoError(t, err)

	// Setup mock HTTP client
	mockRT := &mockRoundTripper{
		handler: func(req *http.Request) (*http.Response, error) {
			switch req.URL.String() {
			case issuerURL + "/.well-known/openid-configuration":
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewReader(discoveryJSON)),
				}, nil
			case issuerURL + "/.well-known/jwks.json":
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewReader(jwksJSON)),
				}, nil
			default:
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(strings.NewReader("Not Found")),
				}, nil
			}
		},
	}

	// Create authenticator with mock client
	auth := &JWTAuthenticator{
		issuerURL:      issuerURL,
		audience:       audience,
		requiredScopes: requiredScopes,
		httpClient:     &http.Client{Transport: mockRT},
	}

	// Discover and refresh key set using mock client
	jwksURL, err := auth.discoverJWKS(t.Context())
	require.NoError(t, err)
	assert.Equal(t, issuerURL+"/.well-known/jwks.json", jwksURL)

	// Create a simple key set without using the cache
	keySet, err2 := jwk.Parse(jwksJSON)
	require.NoError(t, err2)
	auth.keySet = keySet

	tests := []struct {
		name           string
		authHeader     string
		tokenClaims    map[string]any
		expectedStatus int
		expectedUser   string
	}{
		{
			name:           "Missing Authorization header",
			authHeader:     "",
			expectedStatus: http.StatusUnauthorized,
		},
		{
			name:           "Invalid Authorization format",
			authHeader:     "InvalidFormat",
			expectedStatus: http.StatusUnauthorized,
		},
		{
			name:           "Invalid Bearer format",
			authHeader:     "Basic dGVzdDp0ZXN0",
			expectedStatus: http.StatusUnauthorized,
		},
		{
			name:       "Bearer prefix is case-insensitive",
			authHeader: "bearer %s",
			tokenClaims: map[string]any{
				"iss":   issuerURL,
				"sub":   "user123",
				"aud":   audience,
				"scope": "read write",
			},
			expectedStatus: http.StatusOK,
			expectedUser:   "user123",
		},
		{
			name:       "Valid token with all required scopes",
			authHeader: "Bearer %s",
			tokenClaims: map[string]any{
				"iss":   issuerURL,
				"sub":   "user123",
				"aud":   audience,
				"scope": "read write",
			},
			expectedStatus: http.StatusOK,
			expectedUser:   "user123",
		},
		{
			name:       "Valid token with scopes as array",
			authHeader: "Bearer %s",
			tokenClaims: map[string]any{
				"iss":    issuerURL,
				"sub":    "user456",
				"aud":    audience,
				"scopes": []string{"read", "write", "admin"},
			},
			expectedStatus: http.StatusOK,
			expectedUser:   "user456",
		},
		{
			name:       "Invalid issuer",
			authHeader: "Bearer %s",
			tokenClaims: map[string]any{
				"iss":   "https://wrong-issuer.com",
				"sub":   "user789",
				"aud":   audience,
				"scope": "read write",
			},
			expectedStatus: http.StatusUnauthorized,
		},
		{
			name:       "Invalid audience",
			authHeader: "Bearer %s",
			tokenClaims: map[string]any{
				"iss":   issuerURL,
				"sub":   "user999",
				"aud":   "wrong-audience",
				"scope": "read write",
			},
			expectedStatus: http.StatusUnauthorized,
		},
		{
			name:       "Missing required scope",
			authHeader: "Bearer %s",
			tokenClaims: map[string]any{
				"iss":   issuerURL,
				"sub":   "user111",
				"aud":   audience,
				"scope": "write", // Missing "read" scope
			},
			expectedStatus: http.StatusUnauthorized,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create test handler
			testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Verify user context
				user, ok := GetUser(r.Context())
				if tt.expectedUser != "" && (!ok || tt.expectedUser != user) {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.WriteHeader(http.StatusOK)
			})

			// Wrap with middleware
			handler := auth.Middleware(testHandler)

			// Create request
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/test", nil)

			// Set authorization header
			if tt.authHeader != "" {
				if tt.tokenClaims != nil {
					// Create and sign token
					token := createTestToken(t, privateKey, kid, tt.tokenClaims)
					req.Header.Set("Authorization", fmt.Sprintf(tt.authHeader, token))
				} else {
					req.Header.Set("Authorization", tt.authHeader)
				}
			}

			// Execute request
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			// Verify status code
			assert.Equal(t, tt.expectedStatus, rr.Code)
		})
	}
}

func TestValidateScopes(t *testing.T) {
	const (
		issuerURL = "https://auth.example.com"
		audience  = "test-audience"
	)

	// Create authenticator
	auth := &JWTAuthenticator{
		issuerURL:      issuerURL,
		audience:       audience,
		requiredScopes: []string{"read", "write"},
	}

	tests := []struct {
		name        string
		claims      map[string]any
		expectError bool
	}{
		{
			name: "Scopes as space-delimited string",
			claims: map[string]any{
				"scope": "read write admin",
			},
			expectError: false,
		},
		{
			name: "Scopes as array",
			claims: map[string]any{
				"scopes": []string{"read", "write", "admin"},
			},
			expectError: false,
		},
		{
			name: "Scopes as interface array",
			claims: map[string]any{
				"scopes": []any{"read", "write"},
			},
			expectError: false,
		},
		{
			name: "Missing required scope",
			claims: map[string]any{
				"scope": "read admin", // Missing "write"
			},
			expectError: true,
		},
		{
			name:        "No scope claim",
			claims:      map[string]any{},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token := jwt.New()
			for k, v := range tt.claims {
				err := token.Set(k, v)
				require.NoError(t, err)
			}

			err := auth.validateScopes(token)
			if tt.expectError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestGetClaimFunctions(t *testing.T) {
	// Create a test token with various claims
	token := jwt.New()
	err := token.Set(jwt.SubjectKey, "user123")
	require.NoError(t, err)
	err = token.Set(jwt.IssuerKey, "https://auth.example.com")
	require.NoError(t, err)
	err = token.Set(jwt.AudienceKey, []string{"aud1", "aud2"})
	require.NoError(t, err)
	err = token.Set(jwt.JwtIDKey, "jwt-id-123")
	require.NoError(t, err)
	err = token.Set("custom_string", "custom_value")
	require.NoError(t, err)
	err = token.Set("custom_array", []string{"val1", "val2"})
	require.NoError(t, err)
	err = token.Set("custom_interface_array", []any{"val3", "val4"})
	require.NoError(t, err)

	// Create context with token
	ctx := t.Context()
	ctx = context.WithValue(ctx, claimsContextKey{}, token)
	ctx = context.WithValue(ctx, userContextKey{}, "user123")

	t.Run("GetUser", func(t *testing.T) {
		user, ok := GetUser(ctx)
		assert.True(t, ok)
		assert.Equal(t, "user123", user)

		// Test with empty context
		user, ok = GetUser(t.Context()) //nolint:contextcheck
		assert.False(t, ok)
		assert.Empty(t, user)
	})

	t.Run("GetClaims", func(t *testing.T) {
		claims, ok := GetClaims(ctx)
		assert.True(t, ok)
		assert.NotNil(t, claims)

		// Test with empty context
		claims, ok = GetClaims(t.Context()) //nolint:contextcheck
		assert.False(t, ok)
		assert.Nil(t, claims)
	})
}

func TestDiscoverJWKS(t *testing.T) {
	issuerURL := "https://auth.example.com"

	tests := []struct {
		name          string
		discoveryResp *OIDCDiscovery
		statusCode    int
		expectError   bool
		expectedJWKS  string
	}{
		{
			name: "Valid discovery",
			discoveryResp: &OIDCDiscovery{
				Issuer:  issuerURL,
				JWKSURI: "https://auth.example.com/jwks",
			},
			statusCode:   http.StatusOK,
			expectError:  false,
			expectedJWKS: "https://auth.example.com/jwks",
		},
		{
			name: "Missing JWKS URI",
			discoveryResp: &OIDCDiscovery{
				Issuer: issuerURL,
			},
			statusCode:  http.StatusOK,
			expectError: true,
		},
		{
			name:        "HTTP error",
			statusCode:  500,
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var body []byte
			if tt.discoveryResp != nil {
				var err error
				body, err = json.Marshal(tt.discoveryResp)
				require.NoError(t, err)
			} else {
				body = []byte("error")
			}

			// Setup mock HTTP client
			mockRT := &mockRoundTripper{
				handler: func(req *http.Request) (*http.Response, error) {
					if req.URL.String() == "https://auth.example.com/.well-known/openid-configuration" {
						return &http.Response{
							StatusCode: tt.statusCode,
							Body:       io.NopCloser(bytes.NewBuffer(body)),
						}, nil
					}
					return &http.Response{
						StatusCode: http.StatusNotFound,
						Body:       io.NopCloser(bytes.NewBufferString("Not Found")),
					}, nil
				},
			}

			auth := &JWTAuthenticator{
				issuerURL:  issuerURL,
				httpClient: &http.Client{Transport: mockRT},
			}

			jwksURL, err := auth.discoverJWKS(t.Context())
			if tt.expectError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.expectedJWKS, jwksURL)
			}
		})
	}
}

func TestExpiredToken(t *testing.T) {
	issuerURL := "https://auth.example.com"
	audience := "test-audience"

	// Generate test keys
	privateKey, publicKey := generateTestKeyPair(t)
	kid := "test-key-1"
	jwks := createTestJWKS(t, kid, publicKey)

	// Create authenticator with mocked JWKS
	auth := &JWTAuthenticator{
		issuerURL: issuerURL,
		audience:  audience,
		keySet:    jwks,
	}

	// Create an expired token
	token := jwt.New()
	err := token.Set(jwt.IssuerKey, issuerURL)
	require.NoError(t, err)
	err = token.Set(jwt.SubjectKey, "user123")
	require.NoError(t, err)
	err = token.Set(jwt.AudienceKey, audience)
	require.NoError(t, err)
	err = token.Set(jwt.ExpirationKey, time.Now().Add(-time.Hour)) // Expired 1 hour ago
	require.NoError(t, err)
	err = token.Set(jwt.IssuedAtKey, time.Now().Add(-2*time.Hour))
	require.NoError(t, err)

	// Sign the token with the kid in the header
	hdrs := jws.NewHeaders()
	err = hdrs.Set(jws.KeyIDKey, kid)
	require.NoError(t, err)

	signedToken, err := jwt.Sign(token, jwt.WithKey(jwa.RS256(), privateKey, jws.WithProtectedHeaders(hdrs)))
	require.NoError(t, err)

	// Validate should fail due to expiration
	_, err = auth.validateToken(t.Context(), string(signedToken))
	require.Error(t, err)
	require.ErrorContains(t, err, "exp")
}

func TestDomainsClaim(t *testing.T) {
	const (
		issuerURL    = "https://auth.example.com"
		audience     = "test-audience"
		kid          = "test-key-1"
		domainsClaim = "allowed_domains"
	)

	// Generate test keys
	privateKey, publicKey := generateTestKeyPair(t)
	jwks := createTestJWKS(t, kid, publicKey)

	// Marshal JWKS to JSON
	jwksJSON, err := json.Marshal(jwks)
	require.NoError(t, err)

	// Create mock responses
	discoveryResponse := OIDCDiscovery{
		Issuer:  issuerURL,
		JWKSURI: issuerURL + "/.well-known/jwks.json",
	}
	discoveryJSON, err := json.Marshal(discoveryResponse)
	require.NoError(t, err)

	// Setup mock HTTP client
	mockRT := &mockRoundTripper{
		handler: func(req *http.Request) (*http.Response, error) {
			switch req.URL.String() {
			case issuerURL + "/.well-known/openid-configuration":
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewReader(discoveryJSON)),
				}, nil
			case issuerURL + "/.well-known/jwks.json":
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewReader(jwksJSON)),
				}, nil
			default:
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(strings.NewReader("Not Found")),
				}, nil
			}
		},
	}

	tests := []struct {
		name            string
		domainsClaim    string // Empty means not configured
		tokenClaims     map[string]any
		expectedStatus  int
		expectedDomains []string // nil means context should have nil value
		checkContext    bool     // Whether to check the context value
	}{
		{
			name:         "Domains claim not configured - should have nil value in context",
			domainsClaim: "",
			tokenClaims: map[string]any{
				"iss":   issuerURL,
				"sub":   "user123",
				"aud":   audience,
				"scope": "read",
			},
			expectedStatus: http.StatusOK,
			checkContext:   false,
		},
		{
			name:         "Domains claim configured but not found in token - error",
			domainsClaim: domainsClaim,
			tokenClaims: map[string]any{
				"iss":   issuerURL,
				"sub":   "user123",
				"aud":   audience,
				"scope": "read",
			},
			expectedStatus: http.StatusUnauthorized,
			checkContext:   false,
		},
		{
			name:         "Domains claim found with array of strings",
			domainsClaim: domainsClaim,
			tokenClaims: map[string]any{
				"iss":        issuerURL,
				"sub":        "user123",
				"aud":        audience,
				"scope":      "read",
				domainsClaim: []string{"example.com", "test.com", "demo.org"},
			},
			expectedStatus:  http.StatusOK,
			expectedDomains: []string{"example.com", "test.com", "demo.org"},
			checkContext:    true,
		},
		{
			name:         "Domains claim found with array of any",
			domainsClaim: domainsClaim,
			tokenClaims: map[string]any{
				"iss":        issuerURL,
				"sub":        "user123",
				"aud":        audience,
				"scope":      "read",
				domainsClaim: []any{"example.com", "test.com"},
			},
			expectedStatus:  http.StatusOK,
			expectedDomains: []string{"example.com", "test.com"},
			checkContext:    true,
		},
		{
			name:         "Domains claim found with comma-separated string",
			domainsClaim: domainsClaim,
			tokenClaims: map[string]any{
				"iss":        issuerURL,
				"sub":        "user123",
				"aud":        audience,
				"scope":      "read",
				domainsClaim: "example.com, test.com, demo.org",
			},
			expectedStatus:  http.StatusOK,
			expectedDomains: []string{"example.com", "test.com", "demo.org"},
			checkContext:    true,
		},
		{
			name:         "Domains claim found with comma-separated string without spaces",
			domainsClaim: domainsClaim,
			tokenClaims: map[string]any{
				"iss":        issuerURL,
				"sub":        "user123",
				"aud":        audience,
				"scope":      "read",
				domainsClaim: "example.com,test.com,demo.org",
			},
			expectedStatus:  http.StatusOK,
			expectedDomains: []string{"example.com", "test.com", "demo.org"},
			checkContext:    true,
		},
		{
			name:         "Domains claim found with empty string",
			domainsClaim: domainsClaim,
			tokenClaims: map[string]any{
				"iss":        issuerURL,
				"sub":        "user123",
				"aud":        audience,
				"scope":      "read",
				domainsClaim: "",
			},
			expectedStatus:  http.StatusOK,
			expectedDomains: []string{""},
			checkContext:    true,
		},
		{
			name:         "Domains claim found with empty array",
			domainsClaim: domainsClaim,
			tokenClaims: map[string]any{
				"iss":        issuerURL,
				"sub":        "user123",
				"aud":        audience,
				"scope":      "read",
				domainsClaim: []string{},
			},
			expectedStatus:  http.StatusOK,
			expectedDomains: []string{},
			checkContext:    true,
		},
		{
			name:         "Domains claim found with invalid value (number) - error",
			domainsClaim: domainsClaim,
			tokenClaims: map[string]any{
				"iss":        issuerURL,
				"sub":        "user123",
				"aud":        audience,
				"scope":      "read",
				domainsClaim: 12345,
			},
			expectedStatus: http.StatusUnauthorized,
			checkContext:   false,
		},
		{
			name:         "Domains claim found with invalid value (boolean) - error",
			domainsClaim: domainsClaim,
			tokenClaims: map[string]any{
				"iss":        issuerURL,
				"sub":        "user123",
				"aud":        audience,
				"scope":      "read",
				domainsClaim: true,
			},
			expectedStatus: http.StatusUnauthorized,
			checkContext:   false,
		},
		{
			name:         "Domains claim found with invalid value (object) - error",
			domainsClaim: domainsClaim,
			tokenClaims: map[string]any{
				"iss":        issuerURL,
				"sub":        "user123",
				"aud":        audience,
				"scope":      "read",
				domainsClaim: map[string]any{"domain": "example.com"},
			},
			expectedStatus: http.StatusUnauthorized,
			checkContext:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create authenticator with mock client and domains claim setting
			auth := &JWTAuthenticator{
				issuerURL:    issuerURL,
				audience:     audience,
				domainsClaim: tt.domainsClaim,
				httpClient:   &http.Client{Transport: mockRT},
			}

			// Create a simple key set without using the cache
			keySet, err2 := jwk.Parse(jwksJSON)
			require.NoError(t, err2)
			auth.keySet = keySet

			// Create test handler that checks the context
			var (
				capturedDomains []string
				capturedOk      bool
			)
			testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.checkContext {
					capturedDomains, capturedOk = GetDomains(r.Context())
				}
				w.WriteHeader(http.StatusOK)
			})

			// Wrap with middleware
			handler := auth.Middleware(testHandler)

			// Create token
			token := createTestToken(t, privateKey, kid, tt.tokenClaims)

			// Create request
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/test", nil)
			req.Header.Set("Authorization", "Bearer "+token)

			// Execute request
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			// Verify status code
			require.Equal(t, tt.expectedStatus, rr.Code)

			// Verify context values if expected
			if tt.checkContext && tt.expectedStatus == http.StatusOK {
				assert.True(t, capturedOk, "GetDomains should return ok=true")
				if tt.expectedDomains == nil {
					require.Nil(t, capturedDomains, "Expected nil domains in context")
				} else {
					require.Equal(t, tt.expectedDomains, capturedDomains, "Expected domains to match")
				}
			}
		})
	}
}

// signTestToken signs a token for the issuer and audience with the given algorithm, key and key ID
func signTestToken(t *testing.T, alg jwa.SignatureAlgorithm, key any, kid string, issuer string, audience string, subject string) string {
	t.Helper()

	token, err := jwt.NewBuilder().
		Issuer(issuer).
		Audience([]string{audience}).
		Subject(subject).
		IssuedAt(time.Now()).
		Expiration(time.Now().Add(time.Hour)).
		Build()
	require.NoError(t, err)

	hdrs := jws.NewHeaders()
	err = hdrs.Set(jws.KeyIDKey, kid)
	require.NoError(t, err)

	signed, err := jwt.Sign(token, jwt.WithKey(alg, key, jws.WithProtectedHeaders(hdrs)))
	require.NoError(t, err)

	return string(signed)
}

// TestNewJWTAuthenticator_FetchesMLDSAKeys verifies that an issuer publishing only an ML-DSA key works through OIDC discovery and the JWKS cache
func TestNewJWTAuthenticator_FetchesMLDSAKeys(t *testing.T) {
	const (
		audience = "test-audience"
		kid      = "mldsa-key"
	)

	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	pubJWK, err := jwk.Import[jwk.Key](mldsaKey.PublicKey())
	require.NoError(t, err)
	err = pubJWK.Set(jwk.KeyIDKey, kid)
	require.NoError(t, err)
	set := jwk.NewSet()
	err = set.AddKey(pubJWK)
	require.NoError(t, err)
	jwksJSON, err := json.Marshal(set)
	require.NoError(t, err)

	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	discoveryJSON, err := json.Marshal(OIDCDiscovery{Issuer: srv.URL, JWKSURI: srv.URL + "/jwks"})
	require.NoError(t, err)
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(discoveryJSON)
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksJSON)
	})

	a, err := NewJWTAuthenticator(t.Context(), srv.URL, audience, nil, "")
	require.NoError(t, err)

	var gotUser string
	handler := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, _ = GetUser(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/test", nil)
	req.Header.Set("Authorization", "Bearer "+signTestToken(t, jwa.MLDSA87(), mldsaKey, kid, srv.URL, audience, "mldsa-user"))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, "mldsa-user", gotUser)
}

// TestMiddleware_MLDSATokens verifies that tokens signed with ML-DSA by an OIDC issuer are accepted, alongside RSA tokens from the same JWKS
// The JWKS is serialized to JSON and parsed back, as it is when fetched from the issuer
func TestMiddleware_MLDSATokens(t *testing.T) {
	const (
		issuerURL = "https://auth.example.com"
		audience  = "test-audience"
		mldsaKid  = "mldsa-key"
		rsaKid    = "rsa-key"
	)

	// An issuer that publishes an ML-DSA-65 key next to a classical RSA key
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	rsaKey, rsaPub := generateTestKeyPair(t)

	mldsaJWK, err := jwk.Import[jwk.Key](mldsaKey.PublicKey())
	require.NoError(t, err)
	err = mldsaJWK.Set(jwk.KeyIDKey, mldsaKid)
	require.NoError(t, err)

	set := createTestJWKS(t, rsaKid, rsaPub)
	err = set.AddKey(mldsaJWK)
	require.NoError(t, err)

	jwksJSON, err := json.Marshal(set)
	require.NoError(t, err)
	keySet, err := jwk.Parse(jwksJSON)
	require.NoError(t, err)

	// The published ML-DSA key is an AKP key that names its algorithm, which is how the algorithm is inferred during verification
	parsedKey, ok := keySet.LookupKeyID(mldsaKid)
	require.True(t, ok)
	assert.Equal(t, jwa.AKP(), parsedKey.KeyType())
	alg, ok := parsedKey.Algorithm()
	require.True(t, ok)
	assert.Equal(t, jwa.MLDSA65().String(), alg.String())

	a := &JWTAuthenticator{
		issuerURL: issuerURL,
		audience:  audience,
		keySet:    keySet,
	}

	// A different ML-DSA-65 key that the issuer does not publish
	otherKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	// An ML-DSA-44 key, to check that a token can't claim a different parameter set than the published key
	otherParamsKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)

	tests := []struct {
		name           string
		token          string
		expectedStatus int
		expectedUser   string
	}{
		{
			name:           "ML-DSA-65 token",
			token:          signTestToken(t, jwa.MLDSA65(), mldsaKey, mldsaKid, issuerURL, audience, "mldsa-user"),
			expectedStatus: http.StatusOK,
			expectedUser:   "mldsa-user",
		},
		{
			name:           "RSA token from the same JWKS",
			token:          signTestToken(t, jwa.RS256(), rsaKey, rsaKid, issuerURL, audience, "rsa-user"),
			expectedStatus: http.StatusOK,
			expectedUser:   "rsa-user",
		},
		{
			name:           "ML-DSA token signed by an unpublished key",
			token:          signTestToken(t, jwa.MLDSA65(), otherKey, mldsaKid, issuerURL, audience, "attacker"),
			expectedStatus: http.StatusUnauthorized,
		},
		{
			name:           "ML-DSA-44 token claiming the ML-DSA-65 key ID",
			token:          signTestToken(t, jwa.MLDSA44(), otherParamsKey, mldsaKid, issuerURL, audience, "attacker"),
			expectedStatus: http.StatusUnauthorized,
		},
		{
			name:           "ML-DSA token for another audience",
			token:          signTestToken(t, jwa.MLDSA65(), mldsaKey, mldsaKid, issuerURL, "other-audience", "mldsa-user"),
			expectedStatus: http.StatusUnauthorized,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotUser string
			handler := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotUser, _ = GetUser(r.Context())
				w.WriteHeader(http.StatusOK)
			}))

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/test", nil)
			req.Header.Set("Authorization", "Bearer "+tt.token)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			assert.Equal(t, tt.expectedStatus, rr.Code)
			assert.Equal(t, tt.expectedUser, gotUser)
		})
	}
}
