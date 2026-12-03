package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"uuid"

	"github.com/go-chi/chi/v5"

	"github.com/forgekeep/nebula-mesh/internal/caimport"
	"github.com/forgekeep/nebula-mesh/internal/keystore"
	"github.com/forgekeep/nebula-mesh/internal/models"
	"github.com/forgekeep/nebula-mesh/internal/pki"
	"github.com/forgekeep/nebula-mesh/internal/secretingress"
	"github.com/forgekeep/nebula-mesh/internal/store"
)

// caView wraps a CA model with pre-computed display state for templates.
type caView struct {
	*models.CA
	IsExpiringSoon bool
}

// ErrCAMasterNotConfigured is returned by mintCAForOperator when the
// master keystore is not wired. Auto-provision skips silently on this error.
var ErrCAMasterNotConfigured = errors.New("ca master key not configured")

// WithMaster wires the keystore master the CA-create handler needs.
// Without it, /ui/cas/new renders an inline error pointing at the
// NEBULA_MGMT_MASTER_KEY docs instead of failing with a 500.
func (w *Web) WithMaster(m *keystore.Master) {
	w.caMaster = m
	w.configureCAImporter()
}

// WithCAImportLimits sets server-side encrypted-key resource caps.
func (w *Web) WithCAImportLimits(limits caimport.Limits) {
	w.caImportLimits = limits
	w.configureCAImporter()
}

// WithCAImporter installs the process-shared importer used by API and Web.
func (w *Web) WithCAImporter(importer caimport.Importer) {
	w.caImporter = importer
}

// WithSecretIngressPolicy sets the transport guard for private-key uploads.
func (w *Web) WithSecretIngressPolicy(policy secretingress.Policy) {
	w.secretIngress = policy
}

func (w *Web) configureCAImporter() {
	if w.caMaster == nil {
		w.caImporter = nil
		return
	}
	w.caImporter = caimport.NewService(w.store, w.caMaster, w.caImportLimits)
}

func (w *Web) secretIngressMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/ui/cas/import" {
			if !w.secretIngress.Allows(r) {
				http.Error(rw, "CA private key import requires direct TLS, literal-loopback HTTP, or an explicitly trusted local TLS proxy", http.StatusUpgradeRequired)
				return
			}
			// SEC-SECRET-001: this middleware runs before the outer CSRF
			// middleware, which may scan the multipart body for its token.
			// Apply the protected-route authentication/2FA gate first.
			w.requireAuth(next).ServeHTTP(rw, r)
			return
		}
		next.ServeHTTP(rw, r)
	})
}

func (w *Web) handleCAsList(rw http.ResponseWriter, r *http.Request) {
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	var (
		cas []*models.CA
		err error
	)
	if op.Role == "admin" {
		cas, err = w.store.ListCAs(r.Context())
	} else {
		cas, err = w.store.ListCAsByOwner(r.Context(), op.ID)
	}
	if err != nil {
		w.logger.Error("list cas", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	// Pre-compute IsExpiringSoon for each CA using pki.ShouldRenew threshold.
	caViews := make([]*caView, len(cas))
	for i, ca := range cas {
		caViews[i] = &caView{
			CA:             ca,
			IsExpiringSoon: pki.ShouldRenew(ca.NotBefore, ca.NotAfter),
		}
	}
	w.renderForRequest(rw, r, "cas_list.html", map[string]any{
		"Active":  "cas",
		"CAs":     caViews,
		"IsAdmin": op.Role == "admin",
	})
}

func (w *Web) handleCANewPage(rw http.ResponseWriter, r *http.Request) {
	w.renderForRequest(rw, r, "ca_new.html", map[string]any{
		"Active":      "cas",
		"Error":       "",
		"MasterReady": w.caMaster != nil,
	})
}

func (w *Web) handleCAImportPage(rw http.ResponseWriter, r *http.Request) {
	w.renderForRequest(rw, r, "ca_import.html", map[string]any{
		"Active":      "cas",
		"Error":       "",
		"MasterReady": w.caImporter != nil,
	})
}

func (w *Web) handleCAImport(rw http.ResponseWriter, r *http.Request) {
	if w.caImporter == nil {
		w.renderCAImportError(rw, r, http.StatusServiceUnavailable, "CA import requires NEBULA_MGMT_MASTER_KEY to be configured")
		return
	}
	request, err := readWebCAImportMultipart(r)
	if err != nil {
		var maxBytesError *http.MaxBytesError
		if errors.Is(err, caimport.ErrInputTooLarge) || errors.As(err, &maxBytesError) {
			http.Error(rw, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		w.renderCAImportError(rw, r, http.StatusBadRequest, "Invalid multipart form")
		return
	}
	defer request.zeroizeSecrets()
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	imported, err := w.caImporter.Import(r.Context(), caimport.Request{
		Name:            strings.TrimSpace(request.Name),
		OwnerOperatorID: op.ID,
		CertificatePEM:  request.CertificatePEM,
		PrivateKeyPEM:   request.PrivateKeyPEM,
		Passphrase:      request.Passphrase,
	})
	if err != nil {
		status, message := webCAImportError(err)
		if errors.Is(err, caimport.ErrDecryptBusy) {
			rw.Header().Set("Retry-After", "1")
		}
		w.renderCAImportError(rw, r, status, message)
		return
	}
	_ = w.store.AddAuditEntry(r.Context(), op.Username, "ca.imported", imported.ID, "fingerprint="+imported.Fingerprint)
	http.Redirect(rw, r, "/ui/cas/"+imported.ID, http.StatusSeeOther)
}

func (w *Web) renderCAImportError(rw http.ResponseWriter, r *http.Request, status int, message string) {
	w.renderForRequestWithStatus(rw, r, status, "ca_import.html", map[string]any{
		"Active":      "cas",
		"Error":       message,
		"MasterReady": w.caImporter != nil,
	})
}

type webCAImportRequest struct {
	Name           string
	CertificatePEM []byte
	PrivateKeyPEM  []byte
	Passphrase     []byte
}

func (r *webCAImportRequest) zeroizeSecrets() {
	keystore.Zeroize(r.PrivateKeyPEM)
	keystore.Zeroize(r.Passphrase)
}

func readWebCAImportMultipart(r *http.Request) (webCAImportRequest, error) {
	reader, err := r.MultipartReader()
	if err != nil {
		return webCAImportRequest{}, err
	}

	var request webCAImportRequest
	seen := make(map[string]struct{}, 5)
	fail := func(err error) (webCAImportRequest, error) {
		request.zeroizeSecrets()
		return webCAImportRequest{}, err
	}
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fail(err)
		}

		field := part.FormName()
		if _, duplicate := seen[field]; duplicate {
			_ = part.Close()
			return fail(fmt.Errorf("duplicate multipart field %q", field))
		}
		var maxBytes int64
		switch field {
		case "name":
			maxBytes = 4 << 10
		case "certificate", "private_key":
			maxBytes = 1 << 20
		case "passphrase":
			maxBytes = 64 << 10
		case csrfFormField:
			maxBytes = 4 << 10
		default:
			_ = part.Close()
			return fail(fmt.Errorf("unknown multipart field %q", field))
		}

		value, readErr := io.ReadAll(io.LimitReader(part, maxBytes+1))
		closeErr := part.Close()
		if readErr != nil {
			keystore.Zeroize(value)
			return fail(readErr)
		}
		if closeErr != nil {
			keystore.Zeroize(value)
			return fail(closeErr)
		}
		if int64(len(value)) > maxBytes {
			keystore.Zeroize(value)
			return fail(caimport.ErrInputTooLarge)
		}
		seen[field] = struct{}{}
		switch field {
		case "name":
			request.Name = string(value)
			keystore.Zeroize(value)
		case "certificate":
			request.CertificatePEM = value
		case "private_key":
			request.PrivateKeyPEM = value
		case "passphrase":
			request.Passphrase = value
		case csrfFormField:
			keystore.Zeroize(value)
		}
	}

	for _, required := range []string{"name", "certificate", "private_key"} {
		if _, ok := seen[required]; !ok {
			return fail(fmt.Errorf("missing multipart field %q", required))
		}
	}
	return request, nil
}

func webCAImportError(err error) (int, string) {
	switch {
	case errors.Is(err, caimport.ErrDuplicateCA):
		return http.StatusConflict, "CA already imported"
	case errors.Is(err, caimport.ErrDecryptBusy):
		return http.StatusTooManyRequests, "Another encrypted CA key import is in progress"
	case errors.Is(err, caimport.ErrInputTooLarge):
		return http.StatusRequestEntityTooLarge, "CA import input is too large"
	case errors.Is(err, caimport.ErrKDFLimits):
		return http.StatusBadRequest, "Encrypted private key exceeds configured KDF limits"
	case errors.Is(err, caimport.ErrMasterKeyUnavailable):
		return http.StatusServiceUnavailable, "CA import requires NEBULA_MGMT_MASTER_KEY to be configured"
	default:
		return http.StatusBadRequest, "Invalid CA certificate, private key, or passphrase"
	}
}

// mintCAForOperator generates a fresh per-operator CA with the given name
// and duration, wraps the private key under the configured master keystore,
// persists to the store, and writes a "ca.created" audit entry. Returns
// ErrCAMasterNotConfigured if w.caMaster is nil. Caller is responsible for
// any HTTP-level error mapping or redirect. The returned CA has Status set
// to models.CAStatusActive.
func (w *Web) mintCAForOperator(ctx context.Context, op *models.Operator, name string, duration time.Duration) (*models.CA, error) {
	if w.caMaster == nil {
		return nil, ErrCAMasterNotConfigured
	}

	mgr, err := pki.NewCA(name, duration)
	if err != nil {
		w.logger.Error("generate ca", "error", err)
		return nil, err
	}
	rawKey := mgr.RawKey()
	defer keystore.Zeroize(rawKey)

	// Mint the CA ID before sealing: both envelope layers bind it as AAD
	// so an envelope copied into another CA's row fails to decrypt.
	caID := uuid.NewV4().String()
	dek, wrappedDEK, err := w.caMaster.GenerateDEK([]byte(caID))
	if err != nil {
		w.logger.Error("generate dek", "error", err)
		return nil, err
	}
	defer keystore.Zeroize(dek)

	wrappedKey, err := keystore.SealWithDEK(dek, rawKey, []byte(caID))
	if err != nil {
		w.logger.Error("seal ca key", "error", err)
		return nil, err
	}

	certPEM, err := mgr.CACertPEM()
	if err != nil {
		w.logger.Error("marshal ca cert", "error", err)
		return nil, err
	}

	fp, err := mgr.CACertFingerprint()
	if err != nil {
		w.logger.Error("fingerprint ca cert", "error", err)
		return nil, err
	}

	now := time.Now()
	ca := &models.CA{
		ID:                   caID,
		Name:                 name,
		OwnerOperatorID:      op.ID,
		CertPEM:              string(certPEM),
		Fingerprint:          fp,
		NotBefore:            mgr.CACert().NotBefore(),
		NotAfter:             mgr.CACert().NotAfter(),
		Status:               models.CAStatusActive,
		EncryptedKeyDEK:      wrappedDEK.Ciphertext,
		NonceDEK:             wrappedDEK.Nonce,
		EncryptedKeyMaterial: wrappedKey.Ciphertext,
		NonceKey:             wrappedKey.Nonce,
		CreatedAt:            now,
		UpdatedAt:            now,
	}

	if err := w.store.CreateCA(ctx, ca); err != nil {
		w.logger.Error("create ca", "error", err)
		return nil, err
	}

	_ = w.store.AddAuditEntry(ctx, op.Username, "ca.created", ca.ID, ca.Name)

	return ca, nil
}

// provisionDefaultCA is the idempotent onboarding-time hook for auto-provisioning
// a default CA. If op has zero active CAs, mints <op.Username>-default with a
// 10-year lifetime. Silently skips (returns nil) when the master key is not
// configured or when op already has an active CA. Returns any error from
// mintCAForOperator if minting is attempted.
func (w *Web) provisionDefaultCA(ctx context.Context, op *models.Operator) error {
	// Skip if no master key configured.
	if w.caMaster == nil {
		w.logger.Warn("auto-provision skipped: master key not configured")
		return nil
	}

	// Skip if operator already has an active CA (idempotence).
	cas, err := w.store.ListCAsByOwner(ctx, op.ID)
	if err != nil {
		w.logger.Error("list cas for provision check", "error", err)
		return err
	}
	for _, ca := range cas {
		if ca.Status == models.CAStatusActive {
			return nil
		}
	}

	// Mint the default CA with a 10-year lifetime.
	const tenYears = 10 * 365 * 24 * time.Hour
	_, err = w.mintCAForOperator(ctx, op, models.CertNameWithSuffix(op.Username, "-default"), tenYears)
	return err
}

func (w *Web) handleCACreate(rw http.ResponseWriter, r *http.Request) {
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	if w.caMaster == nil {
		w.renderForRequest(rw, r, "ca_new.html", map[string]any{
			"Active":      "cas",
			"Error":       "CA creation requires NEBULA_MGMT_MASTER_KEY to be configured. See docs/adr/0002-per-operator-cas.md.",
			"MasterReady": false,
		})
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		w.renderForRequest(rw, r, "ca_new.html", map[string]any{
			"Active":      "cas",
			"Error":       "Name is required",
			"MasterReady": true,
		})
		return
	}
	if err := models.ValidateCertName("Name", name); err != nil {
		w.renderForRequest(rw, r, "ca_new.html", map[string]any{
			"Active":      "cas",
			"Error":       err.Error(),
			"MasterReady": true,
		})
		return
	}
	dur := 365 * 24 * time.Hour
	if d := strings.TrimSpace(r.FormValue("duration")); d != "" {
		parsed, err := time.ParseDuration(d)
		if err != nil || parsed <= 0 {
			w.renderForRequest(rw, r, "ca_new.html", map[string]any{
				"Active":      "cas",
				"Error":       "Invalid duration (try e.g. 8760h)",
				"MasterReady": true,
			})
			return
		}
		dur = parsed
	}

	ca, err := w.mintCAForOperator(r.Context(), op, name, dur)
	if err != nil {
		if errors.Is(err, ErrCAMasterNotConfigured) {
			w.renderForRequest(rw, r, "ca_new.html", map[string]any{
				"Active":      "cas",
				"Error":       "CA creation requires NEBULA_MGMT_MASTER_KEY to be configured. See docs/adr/0002-per-operator-cas.md.",
				"MasterReady": false,
			})
			return
		}
		w.logger.Error("mint ca for operator", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}

	http.Redirect(rw, r, "/ui/cas/"+ca.ID, http.StatusSeeOther)
}

func (w *Web) handleCADetail(rw http.ResponseWriter, r *http.Request) {
	c, ok := w.loadAccessibleCA(rw, r)
	if !ok {
		return
	}
	isExpiringSoon := pki.ShouldRenew(c.NotBefore, c.NotAfter)
	w.renderForRequest(rw, r, "ca_detail.html", map[string]any{
		"Active":         "cas",
		"CA":             c,
		"IsExpiringSoon": isExpiringSoon,
		"Error":          r.URL.Query().Get("error"),
	})
}

func (w *Web) handleCARetire(rw http.ResponseWriter, r *http.Request) {
	c, ok := w.loadAccessibleCA(rw, r)
	if !ok {
		return
	}
	if err := w.store.UpdateCAStatus(r.Context(), c.ID, models.CAStatusRetired); err != nil {
		if errors.Is(err, store.ErrMeshImportInProgress) {
			http.Error(rw, "Mesh import collection is in progress for this CA", http.StatusConflict)
			return
		}
		w.logger.Error("retire ca", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	if op := w.session.CurrentOperator(r); op != nil {
		_ = w.store.AddAuditEntry(r.Context(), op.Username, "ca.retired", c.ID, c.Name)
	}
	http.Redirect(rw, r, "/ui/cas/"+c.ID, http.StatusSeeOther)
}

// redirectCAError sends the operator back to the CA detail page with a
// human-readable error in the query string. msg is URL-escaped so store-layer
// text containing URL-significant characters (e.g. a network name with '&',
// '#', or spaces) cannot corrupt the redirect target (#194). The detail
// handler reads it back via Query().Get("error"), which reverses the escape.
func redirectCAError(rw http.ResponseWriter, r *http.Request, caID, msg string) {
	http.Redirect(rw, r, "/ui/cas/"+caID+"?error="+url.QueryEscape(msg), http.StatusSeeOther)
}

func (w *Web) handleCADelete(rw http.ResponseWriter, r *http.Request) {
	c, ok := w.loadAccessibleCA(rw, r)
	if !ok {
		return
	}
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	if err := w.store.DeleteCAForOperator(r.Context(), op.ID, c.ID); err != nil {
		if errors.Is(err, store.ErrCAAccessDenied) {
			http.Error(rw, "you cannot delete this CA", http.StatusForbidden)
			return
		}
		// Common case: still attached to one or more networks. Surface
		// the store-layer message inline rather than a generic 500.
		redirectCAError(rw, r, c.ID, http.StatusText(http.StatusConflict)+": "+err.Error())
		return
	}
	_ = w.store.AddAuditEntry(r.Context(), op.Username, "ca.deleted", c.ID, c.Name)
	http.Redirect(rw, r, "/ui/cas", http.StatusSeeOther)
}

func (w *Web) handleCARotate(rw http.ResponseWriter, r *http.Request) {
	c, ok := w.loadAccessibleCA(rw, r)
	if !ok {
		return
	}
	newCA, err := pki.RotateAndStoreCA(r.Context(), w.store, w.caMaster, w.logger, c)
	if err != nil {
		if errors.Is(err, store.ErrMeshImportInProgress) {
			http.Error(rw, "Mesh import collection is in progress for this CA", http.StatusConflict)
			return
		}
		w.logger.Error("rotate ca", "error", err)
		redirectCAError(rw, r, c.ID, http.StatusText(http.StatusInternalServerError)+": "+err.Error())
		return
	}
	if op := w.session.CurrentOperator(r); op != nil {
		_ = w.store.AddAuditEntry(r.Context(), op.Username, "ca.rotated", newCA.ID,
			fmt.Sprintf("predecessor=%s", c.ID))
	}
	http.Redirect(rw, r, "/ui/cas/"+newCA.ID, http.StatusSeeOther) // #nosec G710 -- same-origin redirect: newCA.ID is a server-generated UUID from RotateAndStoreCA, hardcoded /ui/cas/ prefix keeps Location on the current host
}

// loadAccessibleCA wraps the GetCA + ownership check used by every
// detail / mutating handler. Writes the appropriate response (404 /
// 403) directly and returns ok=false on failure.
func (w *Web) loadAccessibleCA(rw http.ResponseWriter, r *http.Request) (*models.CA, bool) {
	id := chi.URLParam(r, "id")
	c, err := w.store.GetCA(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		http.Error(rw, "CA not found", http.StatusNotFound)
		return nil, false
	}
	if err != nil {
		w.logger.Error("get ca", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return nil, false
	}
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return nil, false
	}
	if op.Role != "admin" && c.OwnerOperatorID != op.ID {
		http.Error(rw, "you do not own this CA", http.StatusForbidden)
		return nil, false
	}
	return c, true
}
