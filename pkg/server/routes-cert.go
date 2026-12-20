package server

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/italypaleale/go-kit/httpserver"
	sloghttp "github.com/samber/slog-http"

	"github.com/italypaleale/le-cert-server/pkg/certmanager"
	"github.com/italypaleale/le-cert-server/pkg/server/auth"
)

// CertificateRequest represents a certificate request
type CertificateRequest struct {
	Domain string `json:"domain"`
}

// CertificateResponse represents a certificate response
type CertificateResponse struct {
	Domain      string    `json:"domain"`
	Certificate string    `json:"certificate"`
	PrivateKey  string    `json:"privateKey"`
	IssuerCert  string    `json:"issuerCert,omitempty"`
	NotBefore   time.Time `json:"notBefore"`
	NotAfter    time.Time `json:"notAfter"`
	Cached      bool      `json:"cached"`
}

// handleGetCertificate handles certificate retrieval/creation requests
func (s *Server) handleGetCertificate(w http.ResponseWriter, r *http.Request) {
	// Parse request
	var req CertificateRequest
	err := json.NewDecoder(r.Body).Decode(&req)
	if err != nil {
		errInvalidBody.WriteResponse(w, r)
		return
	}

	if req.Domain == "" {
		errMissingBodyParam.
			Clone(httpserver.WithMetadata(map[string]string{"name": "domain"})).
			WriteResponse(w, r)
		return
	}

	sloghttp.AddCustomAttributes(r, slog.String("domain", req.Domain))

	// Check if the user can request certificates for the domain
	if !auth.DomainAllowed(r.Context(), req.Domain) {
		slog.WarnContext(r.Context(), "User is not authorized to perform operations on the requested domain")
		errDomainNotAllowed.WriteResponse(w, r)
		return
	}

	// Try to get or obtain certificate
	cert, cached, err := s.manager.ObtainCertificate(r.Context(), req.Domain)
	if err != nil {
		slog.ErrorContext(r.Context(), "Failed to obtain certificate", "error", err)
		errInternal.WriteResponse(w, r)
		return
	}

	// Prepare response
	resp := CertificateResponse{
		Domain:      cert.Domain,
		Certificate: string(cert.Certificate),
		PrivateKey:  string(cert.PrivateKey),
		IssuerCert:  string(cert.IssuerCert),
		NotBefore:   cert.NotBefore,
		NotAfter:    cert.NotAfter,
		Cached:      cached,
	}

	if s.appMetrics != nil {
		s.appMetrics.RecordCertRequest(resp.Domain, resp.Cached)
	}

	w.Header().Set(httpserver.HeaderContentType, httpserver.ContentTypeJson)
	httpserver.RespondWithJSON(w, r, resp)
}

// handleRenewCertificate handles certificate renewal requests
func (s *Server) handleRenewCertificate(w http.ResponseWriter, r *http.Request) {
	// Parse request
	var req CertificateRequest
	err := json.NewDecoder(r.Body).Decode(&req)
	if err != nil {
		errInvalidBody.WriteResponse(w, r)
		return
	}

	if req.Domain == "" {
		errMissingBodyParam.
			Clone(httpserver.WithMetadata(map[string]string{"name": "domain"})).
			WriteResponse(w, r)
		return
	}

	sloghttp.AddCustomAttributes(r, slog.String("domain", req.Domain))

	// Check if the user can request certificates for the domain
	if !auth.DomainAllowed(r.Context(), req.Domain) {
		slog.WarnContext(r.Context(), "User is not authorized to perform operations on the requested domain")
		errDomainNotAllowed.WriteResponse(w, r)
		return
	}

	// Renew certificate
	cert, err := s.manager.RenewCertificate(r.Context(), req.Domain)
	switch {
	case errors.Is(err, certmanager.ErrRenewTooSoon):
		slog.WarnContext(r.Context(), "Refusing to renew certificate that is not yet due for renewal", "error", err)
		errRenewTooSoon.WriteResponse(w, r)
		return
	case errors.Is(err, certmanager.ErrCertificateNotFound):
		slog.WarnContext(r.Context(), "Refusing to renew a certificate that is not stored", "error", err)
		errCertNotFound.WriteResponse(w, r)
		return
	case err != nil:
		slog.ErrorContext(r.Context(), "Failed to renew certificate", "error", err)
		errInternal.WriteResponse(w, r)
		return
	}

	// Prepare response
	resp := CertificateResponse{
		Domain:      cert.Domain,
		Certificate: string(cert.Certificate),
		PrivateKey:  string(cert.PrivateKey),
		IssuerCert:  string(cert.IssuerCert),
		NotBefore:   cert.NotBefore,
		NotAfter:    cert.NotAfter,
		Cached:      false,
	}

	w.Header().Set(httpserver.HeaderContentType, httpserver.ContentTypeJson)
	httpserver.RespondWithJSON(w, r, resp)
}
