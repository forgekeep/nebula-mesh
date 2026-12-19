package web

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/go-chi/chi/v5"
	"github.com/slackhq/nebula/cert"
	"golang.org/x/crypto/bcrypt"

	"github.com/forgekeep/nebula-mesh/internal/bootstraptoken"
	"github.com/forgekeep/nebula-mesh/internal/configinput"
	"github.com/forgekeep/nebula-mesh/internal/mobilebundle"
	"github.com/forgekeep/nebula-mesh/internal/models"
	"github.com/forgekeep/nebula-mesh/internal/pki"
	"github.com/forgekeep/nebula-mesh/internal/revocation"
	"github.com/forgekeep/nebula-mesh/internal/store"
)

// isEnrolmentPath reports whether a path is one of the routes a
// gated-into-2FA operator is still allowed to hit. Keeps the enrolment
// page reachable while everything else 303s back to the gate.
func isEnrolmentPath(path string) bool {
	switch path {
	case "/ui/2fa/required", "/ui/2fa/setup", "/ui/2fa/enable", "/ui/logout":
		return true
	}
	return false
}

// Login label constants mirror those exported by the API server's metrics
// layer (api.ResultOK / api.LoginFactorPassword / …). They are duplicated
// here, not imported, to keep this package free of an api ↔ web edge — the
// api package's metrics layer pre-seeds the same strings so the canonical
// values stay aligned at the point of registration.
const (
	loginResultOK       = "ok"
	loginResultDenied   = "denied"
	loginResultError    = "error"
	loginFactorPassword = "password"
	loginFactorTOTP     = "totp"
	loginFactorRecovery = "recovery"
)

// requireAuth middleware redirects to login if not authenticated. When
// admin-enforced 2FA is on (server_settings.enforce_2fa = "true"), any
// authenticated local operator without TOTP enrolled is redirected to
// /ui/2fa/required and cannot reach any other /ui/* route until they
// complete enrolment. OIDC operators are exempt — their second factor
// is the IdP's job.
func (w *Web) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if !w.session.IsAuthenticated(r) {
			http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
			return
		}
		if op := w.session.CurrentOperator(r); op != nil &&
			!op.TOTPEnabled &&
			op.AuthProvider != models.OperatorAuthOIDC &&
			enforceTOTPEnabled(r.Context(), w.store) &&
			!isEnrolmentPath(r.URL.Path) {
			http.Redirect(rw, r, "/ui/2fa/required", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(rw, r)
	})
}

func (w *Web) handleLoginPage(rw http.ResponseWriter, r *http.Request) {
	w.renderForRequest(rw, r, "login.html", map[string]any{
		"Error":                 "",
		"OIDCEnabled":           w.oidc.Enabled(),
		"AllowSelfRegistration": w.allowSelfRegistrationEffective(r.Context()),
	})
}

func (w *Web) handleLogin(rw http.ResponseWriter, r *http.Request) {
	username := r.FormValue("username")
	password := r.FormValue("password")
	result, ok, err := w.session.Login(rw, r, username, password)
	if err != nil {
		w.recordLogin(loginResultError, loginFactorPassword)
		w.logger.Error("login", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	if !ok {
		w.recordLogin(loginResultDenied, loginFactorPassword)
		w.renderForRequest(rw, r, "login.html", map[string]any{
			"Error":                 "Invalid username or password",
			"OIDCEnabled":           w.oidc.Enabled(),
			"AllowSelfRegistration": w.allowSelfRegistrationEffective(r.Context()),
		})
		return
	}
	if result.NeedsTOTP {
		w.recordLogin(loginResultOK, loginFactorPassword)
		http.Redirect(rw, r, "/ui/login/totp", http.StatusSeeOther)
		return
	}
	w.recordLogin(loginResultOK, loginFactorPassword)
	http.Redirect(rw, r, "/ui/", http.StatusSeeOther)
}

func (w *Web) handleTOTPLoginPage(rw http.ResponseWriter, r *http.Request) {
	if op := w.session.PendingOperator(r); op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	w.renderForRequest(rw, r, "login_totp.html", map[string]any{"Error": ""})
}

const (
	secondFactorAttemptLimit  = 10
	secondFactorAttemptWindow = 15 * time.Minute
)

func (w *Web) handleTOTPLogin(rw http.ResponseWriter, r *http.Request) {
	op := w.session.PendingOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	code := strings.TrimSpace(r.FormValue("code"))
	recovery := strings.TrimSpace(r.FormValue("recovery_code"))
	if code != "" && recovery != "" {
		http.Error(rw, "Enter either an authenticator code or a recovery code.", http.StatusBadRequest)
		return
	}

	allowed, err := w.store.ReserveOperatorSecondFactorAttempt(
		r.Context(), op.ID, time.Now(), secondFactorAttemptWindow, secondFactorAttemptLimit,
	)
	if err != nil {
		w.logger.Error("reserve second-factor attempt", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(rw, "Too many second-factor attempts. Try again later.", http.StatusTooManyRequests)
		return
	}

	ok := false
	usedRecovery := false
	if ts, valid := verifyTOTPWithTimestep(op.TOTPSecret, code); code != "" && valid {
		// Consume the matched timestep atomically (same shape as recovery
		// codes below): a code is one-time within its acceptance window, so
		// an observed/phished code cannot be replayed and two concurrent
		// logins presenting the same code cannot both pass (RFC 6238 §5.2).
		err := w.store.ConsumeOperatorTOTPTimestep(r.Context(), op.ID, ts)
		switch {
		case err == nil:
			ok = true
		case errors.Is(err, store.ErrTOTPReplayed):
			// Code already used this window — a denied login, handled below.
		default:
			// A real store failure must not masquerade as a wrong code:
			// surface it as a 500 and log, rather than silently denying a
			// valid second factor with no operator-side signal.
			w.recordLogin(loginResultError, loginFactorTOTP)
			w.logger.Error("consume totp timestep", "error", err)
			http.Error(rw, "internal error", http.StatusInternalServerError)
			return
		}
	} else if recovery != "" {
		// Consume atomically: the single UPDATE both verifies and
		// marks-used in one statement, which is the one-time
		// guarantee recovery codes need. The trade-off (see #144
		// follow-up) is that a CompleteTwoFactor failure below
		// will have already burned the code; the user must use a
		// different code on retry. That cost is bounded — the user
		// can regenerate codes from /ui/2fa — and is preferred over
		// a verify-then-consume split that opens a TOCTOU window
		// allowing N concurrent sessions from one one-time code.
		if err := w.store.ConsumeOperatorRecoveryCode(r.Context(), op.ID, recovery); err == nil {
			ok = true
			usedRecovery = true
		}
	}

	if !ok {
		factor := loginFactorTOTP
		if recovery != "" {
			factor = loginFactorRecovery
		}
		w.recordLogin(loginResultDenied, factor)
		_ = w.store.AddAuditEntry(r.Context(), op.Username, "operator.2fa.failed", op.ID, "")
		w.renderForRequest(rw, r, "login_totp.html", map[string]any{"Error": "Invalid TOTP code"})
		return
	}
	if err := w.session.CompleteTwoFactor(rw, r, op.ID); err != nil {
		w.recordLogin(loginResultError, loginFactorTOTP)
		w.logger.Error("complete 2fa", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	factor := loginFactorTOTP
	details := "totp"
	if usedRecovery {
		factor = loginFactorRecovery
		details = "recovery"
	}
	w.recordLogin(loginResultOK, factor)
	_ = w.store.AddAuditEntry(r.Context(), op.Username, "operator.2fa.verified", op.ID, details)
	http.Redirect(rw, r, "/ui/", http.StatusSeeOther)
}

func (w *Web) handleLogout(rw http.ResponseWriter, r *http.Request) {
	w.session.Logout(rw, r)
	http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
}

// --- Self-registration ---

func (w *Web) handleRegisterPage(rw http.ResponseWriter, r *http.Request) {
	if !w.allowSelfRegistrationEffective(r.Context()) {
		http.Error(rw, "self-registration is disabled", http.StatusForbidden)
		return
	}
	w.renderForRequest(rw, r, "register.html", map[string]any{"Error": ""})
}

func (w *Web) handleRegister(rw http.ResponseWriter, r *http.Request) {
	if !w.allowSelfRegistrationEffective(r.Context()) {
		http.Error(rw, "self-registration is disabled", http.StatusForbidden)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	confirm := r.FormValue("password_confirm")
	displayName := strings.TrimSpace(r.FormValue("display_name"))

	if username == "" || password == "" {
		w.renderForRequest(rw, r, "register.html", map[string]any{"Error": "Username and password are required"})
		return
	}
	if err := w.passwordPolicy.Validate(password, strings.ToLower(username)); err != nil {
		w.renderForRequest(rw, r, "register.html", map[string]any{"Error": err.Error()})
		return
	}
	if password != confirm {
		w.renderForRequest(rw, r, "register.html", map[string]any{"Error": "Password confirmation does not match"})
		return
	}

	if _, err := w.store.GetOperatorByUsername(r.Context(), username); err == nil {
		// Generic message so an unauthenticated caller cannot enumerate
		// existing operator usernames via a distinct error (#260). The real
		// reason is logged server-side. Run a dummy bcrypt to equalize
		// response time with the username-free path (#296).
		_ = bcrypt.CompareHashAndPassword(dummyPasswordHash, []byte(password))
		w.renderForRequest(rw, r, "register.html", map[string]any{"Error": "Registration failed"})
		w.logger.Info("register: username taken", "username", username)
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		w.logger.Error("register: lookup", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		w.logger.Error("register: hash", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	op := &models.Operator{
		ID:           uuid.NewV4().String(),
		Username:     username,
		DisplayName:  displayName,
		PasswordHash: string(hash),
		Role:         "user",
	}
	if err := w.store.CreateOperator(r.Context(), op); err != nil {
		w.logger.Error("register: create", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	_ = w.store.AddAuditEntry(r.Context(), username, "operator.self_register", op.ID, "")
	if err := w.provisionDefaultCA(r.Context(), op); err != nil {
		w.logger.Warn("auto-provision default CA on register failed", "operator", op.Username, "error", err)
	}
	http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
}

// --- Profile ---

func (w *Web) handleProfilePage(rw http.ResponseWriter, r *http.Request) {
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	w.renderProfile(rw, r, op, nil)
}

// renderProfile loads the operator's CAs and renders the profile page. extra
// merges page-specific fields (e.g. password-change messages) into the template
// data, so callers can re-render the page with an inline result.
func (w *Web) renderProfile(rw http.ResponseWriter, r *http.Request, op *models.Operator, extra map[string]any) {
	cas, err := w.store.ListCAsByOwner(r.Context(), op.ID)
	if err != nil {
		w.logger.Error("list cas for profile", "error", err)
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
	data := map[string]any{
		"Active":   "profile",
		"Operator": op,
		"CAs":      caViews,
		// IsLocal gates the change-password form: OIDC operators have no local
		// password to change.
		"IsLocal": op.AuthProvider == models.OperatorAuthLocal,
	}
	for k, v := range extra {
		data[k] = v
	}
	w.renderForRequest(rw, r, "profile.html", data)
}

// handleChangePassword lets an operator change their own password after proving
// the current one (#259). On success it revokes every other session of the
// operator while keeping the caller's current session alive.
func (w *Web) handleChangePassword(rw http.ResponseWriter, r *http.Request) {
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	// OIDC operators authenticate through the IdP and have no local password.
	if op.AuthProvider != models.OperatorAuthLocal {
		http.Error(rw, "password change is not available for federated accounts", http.StatusForbidden)
		return
	}

	oldPassword := r.FormValue("old_password")
	newPassword := r.FormValue("new_password")
	confirm := r.FormValue("new_password_confirm")

	if err := bcrypt.CompareHashAndPassword([]byte(op.PasswordHash), []byte(oldPassword)); err != nil {
		w.renderProfile(rw, r, op, map[string]any{"PasswordError": "Current password is incorrect"})
		return
	}
	if err := w.passwordPolicy.Validate(newPassword, strings.ToLower(op.Username)); err != nil {
		w.renderProfile(rw, r, op, map[string]any{"PasswordError": err.Error()})
		return
	}
	if newPassword != confirm {
		w.renderProfile(rw, r, op, map[string]any{"PasswordError": "Password confirmation does not match"})
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		w.logger.Error("hash password", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	if err := w.store.UpdateOperatorPassword(r.Context(), op.ID, string(hash)); err != nil {
		w.logger.Error("update password", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	// Revoke every other session so a self-service change after a suspected
	// compromise locks out a stolen cookie, while keeping the caller's current
	// session alive (#259, mirrors the admin-reset cascade in #204, CWE-613).
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		if err := w.store.DeleteOperatorSessionsByOperatorExcept(r.Context(), op.ID, cookie.Value); err != nil {
			w.logger.Error("invalidate other sessions on password change", "error", err)
		}
	}
	_ = w.store.AddAuditEntry(r.Context(), op.Username, "operator.change_password", op.ID, "")
	w.renderProfile(rw, r, op, map[string]any{"PasswordSuccess": "Password changed. Other sessions have been signed out."})
}

// --- 2FA management ---

func (w *Web) handleTwoFAPage(rw http.ResponseWriter, r *http.Request) {
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	w.renderForRequest(rw, r, "twofa.html", map[string]any{
		"Active":      "2fa",
		"Operator":    op,
		"TOTPEnabled": op.TOTPEnabled,
		"Setup":       nil,
		"NewCodes":    nil,
		"Error":       "",
		"Enforced":    enforceTOTPEnabled(r.Context(), w.store),
	})
}

// handleTwoFARequired is the forced-enrolment gate. Identical to the
// regular /ui/2fa page except (a) it is reachable from requireAuth's
// redirect path even when admin-enforced 2FA is on, and (b) the
// template renders without the sidebar so the operator can't navigate
// away. The actual TOTP setup / verification happens on
// /ui/2fa/setup and /ui/2fa/enable as usual.
func (w *Web) handleTwoFARequired(rw http.ResponseWriter, r *http.Request) {
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	if op.TOTPEnabled {
		http.Redirect(rw, r, "/ui/", http.StatusSeeOther)
		return
	}
	w.renderForRequest(rw, r, "twofa.html", map[string]any{
		"Active":      "2fa",
		"Operator":    op,
		"TOTPEnabled": false,
		"Setup":       nil,
		"NewCodes":    nil,
		"Error":       "",
		"Enforced":    true,
		"Required":    true,
	})
}

type totpSetup struct {
	OTPURL      string
	SecretGroup string
	SecretRaw   string
}

func (w *Web) handleTwoFASetup(rw http.ResponseWriter, r *http.Request) {
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	if op.TOTPEnabled {
		http.Redirect(rw, r, "/ui/2fa", http.StatusSeeOther)
		return
	}
	url, secret, err := generateTOTPSecret(op.Username)
	if err != nil {
		w.logger.Error("generate totp", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	// Save the secret but keep totp_enabled=false until verification.
	if err := w.store.SetOperatorTOTP(r.Context(), op.ID, secret, false); err != nil {
		w.logger.Error("save pending totp", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	w.renderForRequest(rw, r, "twofa.html", map[string]any{
		"Active":      "2fa",
		"Operator":    op,
		"TOTPEnabled": false,
		"Setup": &totpSetup{
			OTPURL:      url,
			SecretGroup: encodeSecretForDisplay(secret),
			SecretRaw:   secret,
		},
		"NewCodes": nil,
		"Error":    "",
	})
}

func (w *Web) handleTwoFAEnable(rw http.ResponseWriter, r *http.Request) {
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	if op.TOTPSecret == "" {
		http.Redirect(rw, r, "/ui/2fa", http.StatusSeeOther)
		return
	}
	code := strings.TrimSpace(r.FormValue("code"))
	ts, valid := verifyTOTPWithTimestep(op.TOTPSecret, code)
	if !valid {
		_ = w.store.AddAuditEntry(r.Context(), op.Username, "operator.2fa.enable_failed", op.ID, "")
		w.renderForRequest(rw, r, "twofa.html", map[string]any{
			"Active":      "2fa",
			"Operator":    op,
			"TOTPEnabled": false,
			"Setup": &totpSetup{
				SecretGroup: encodeSecretForDisplay(op.TOTPSecret),
				SecretRaw:   op.TOTPSecret,
			},
			"Error": "Invalid code; try again",
		})
		return
	}
	// Best-effort consume: marks the setup code's timestep used so it
	// cannot double as the next login's second factor. Unlike the login
	// path this is not an auth gate (the session is already
	// authenticated), so a replay error here doesn't block enablement.
	if err := w.store.ConsumeOperatorTOTPTimestep(r.Context(), op.ID, ts); err != nil &&
		!errors.Is(err, store.ErrTOTPReplayed) {
		w.logger.Error("consume totp timestep on enable", "error", err)
	}
	if err := w.store.SetOperatorTOTP(r.Context(), op.ID, op.TOTPSecret, true); err != nil {
		w.logger.Error("enable totp", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	codes, err := generateRecoveryCodes(totpRecoveryCodeCount)
	if err != nil {
		w.logger.Error("generate recovery codes", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	if err := w.store.ReplaceOperatorRecoveryCodes(r.Context(), op.ID, codes); err != nil {
		w.logger.Error("save recovery codes", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	_ = w.store.AddAuditEntry(r.Context(), op.Username, "operator.2fa.enabled", op.ID, "")
	if enforceTOTPEnabled(r.Context(), w.store) {
		// Track that this operator completed forced enrolment so an
		// admin can audit the rollout.
		_ = w.store.AddAuditEntry(r.Context(), op.Username, "operator.2fa.enforced.enrolled", op.ID, "")
	}
	w.renderForRequest(rw, r, "twofa.html", map[string]any{
		"Active":      "2fa",
		"Operator":    op,
		"TOTPEnabled": true,
		"NewCodes":    codes,
		"Error":       "",
	})
}

func (w *Web) handleTwoFADisable(rw http.ResponseWriter, r *http.Request) {
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	if enforceTOTPEnabled(r.Context(), w.store) {
		_ = w.store.AddAuditEntry(r.Context(), op.Username, "operator.2fa.enforced.disable_blocked", op.ID, "")
		http.Error(rw, "Disabling 2FA is not allowed — admin-enforced 2FA is active. Contact your administrator.", http.StatusForbidden)
		return
	}
	password := r.FormValue("password")
	if err := bcrypt.CompareHashAndPassword([]byte(op.PasswordHash), []byte(password)); err != nil {
		_ = w.store.AddAuditEntry(r.Context(), op.Username, "operator.2fa.disable_failed", op.ID, "bad_password")
		w.renderForRequest(rw, r, "twofa.html", map[string]any{
			"Active":      "2fa",
			"Operator":    op,
			"TOTPEnabled": op.TOTPEnabled,
			"Error":       "Password does not match",
		})
		return
	}
	// OWASP ASVS V2.1.7: require the current second factor when
	// disabling MFA so a password-only compromise (phishing, credential
	// stuffing) cannot silently remove 2FA (#296).
	totpCode := r.FormValue("totp_code")
	recoveryCode := r.FormValue("recovery_code")
	secondFactorOK := false
	if totpCode != "" {
		timestep, valid := verifyTOTPWithTimestep(op.TOTPSecret, totpCode)
		if valid {
			if err := w.store.ConsumeOperatorTOTPTimestep(r.Context(), op.ID, timestep); err == nil {
				secondFactorOK = true
			}
		}
	} else if recoveryCode != "" {
		if err := w.store.ConsumeOperatorRecoveryCode(r.Context(), op.ID, recoveryCode); err == nil {
			secondFactorOK = true
		}
	}
	if !secondFactorOK {
		_ = w.store.AddAuditEntry(r.Context(), op.Username, "operator.2fa.disable_failed", op.ID, "bad_second_factor")
		w.renderForRequest(rw, r, "twofa.html", map[string]any{
			"Active":      "2fa",
			"Operator":    op,
			"TOTPEnabled": op.TOTPEnabled,
			"Error":       "Enter a valid TOTP or recovery code to confirm",
		})
		return
	}
	if err := w.store.SetOperatorTOTP(r.Context(), op.ID, "", false); err != nil {
		w.logger.Error("disable totp", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	_ = w.store.AddAuditEntry(r.Context(), op.Username, "operator.2fa.disabled", op.ID, "")
	http.Redirect(rw, r, "/ui/2fa", http.StatusSeeOther)
}

func (w *Web) handleTwoFARegenCodes(rw http.ResponseWriter, r *http.Request) {
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	if !op.TOTPEnabled {
		http.Redirect(rw, r, "/ui/2fa", http.StatusSeeOther)
		return
	}
	codes, err := generateRecoveryCodes(totpRecoveryCodeCount)
	if err != nil {
		w.logger.Error("generate recovery codes", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	if err := w.store.ReplaceOperatorRecoveryCodes(r.Context(), op.ID, codes); err != nil {
		w.logger.Error("save recovery codes", "error", err)
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	_ = w.store.AddAuditEntry(r.Context(), op.Username, "operator.2fa.regen_codes", op.ID, "")
	w.renderForRequest(rw, r, "twofa.html", map[string]any{
		"Active":      "2fa",
		"Operator":    op,
		"TOTPEnabled": true,
		"NewCodes":    codes,
		"Error":       "",
	})
}

func (w *Web) handleFavicon(rw http.ResponseWriter, _ *http.Request) {
	data, err := staticFS.ReadFile("static/favicon.svg")
	if err != nil {
		w.logger.Error("read favicon", "error", err)
		http.Error(rw, "favicon not found", http.StatusNotFound)
		return
	}
	rw.Header().Set("Content-Type", "image/svg+xml")
	rw.Header().Set("Cache-Control", "public, max-age=86400")
	if _, err := rw.Write(data); err != nil {
		w.logger.Error("write favicon", "error", err)
	}
}

// --- Dashboard ---

// hostView is a view-model that augments models.Host with the resolved
// human-readable network name and the computed "online" flag. Embedding
// keeps every existing template field access (.ID, .Name, .NebulaIPs, …)
// working unchanged.
type hostView struct {
	*models.Host
	NetworkName string
	Online      bool
}

// buildHostViews resolves NetworkID → Network.Name for each host and
// stamps the "online" flag (last_seen_at within hostOnlineThreshold). If
// the host's network is not present in networks, NetworkName is left
// empty so the template can fall back to displaying the UUID.
func buildHostViews(hosts []*models.Host, networks []*models.Network) []hostView {
	if len(hosts) == 0 {
		return nil
	}
	idx := make(map[string]string, len(networks))
	for _, n := range networks {
		idx[n.ID] = n.Name
	}
	now := time.Now()
	out := make([]hostView, len(hosts))
	for i, h := range hosts {
		out[i] = hostView{
			Host:        h,
			NetworkName: idx[h.NetworkID],
			Online:      isHostOnline(h.LastSeenAt, hostOnlineThreshold, now),
		}
	}
	return out
}

type dashboardStats struct {
	TotalHosts     int
	EnrolledHosts  int
	PendingHosts   int
	ImportingHosts int
	BlockedHosts   int
	Networks       int
	ExpiringCerts  int
}

func computeStats(hosts []*models.Host, networkCount int) dashboardStats {
	stats := dashboardStats{
		TotalHosts: len(hosts),
		Networks:   networkCount,
	}
	for _, h := range hosts {
		switch h.Status {
		case models.HostStatusEnrolled:
			stats.EnrolledHosts++
			if h.CertExpiresAt != nil && time.Until(*h.CertExpiresAt) < 7*24*time.Hour {
				stats.ExpiringCerts++
			}
		case models.HostStatusPending:
			stats.PendingHosts++
		case models.HostStatusImporting:
			stats.ImportingHosts++
		case models.HostStatusBlocked:
			stats.BlockedHosts++
		}
	}
	return stats
}

// accessibleHosts returns the hosts an operator may see: admins see every
// host; non-admins see only hosts under CAs they own. The owned-CA scope is
// pushed into the query via HostFilter.CAIDs so it applies before ORDER BY /
// LIMIT — a global LIMIT applied before the ownership filter could drop an
// operator's own hosts out of the window, silently undercounting once the
// deployment exceeds the cap (#157, mirrors the API handleListHosts fix in
// #154). A blank ca_id is a legacy pre-multi-CA row: it matches no owned CA
// id, so the SQL scope hides it from non-admins per issue #93.
func (w *Web) accessibleHosts(ctx context.Context, op *models.Operator) ([]*models.Host, error) {
	filter := store.HostFilter{Limit: 1000}
	if op.Role != "admin" {
		cas, err := w.store.ListCAsByOwner(ctx, op.ID)
		if err != nil {
			return nil, err
		}
		if len(cas) == 0 {
			return []*models.Host{}, nil
		}
		caIDs := make([]string, len(cas))
		for i, c := range cas {
			caIDs[i] = c.ID
		}
		filter.CAIDs = caIDs
	}
	return w.store.ListHosts(ctx, filter)
}

func (w *Web) handleDashboard(rw http.ResponseWriter, r *http.Request) {
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	networks, err := w.accessibleNetworks(r.Context(), op)
	if err != nil {
		w.logger.Error("list networks", "error", err)
		http.Error(rw, "Failed to load dashboard", http.StatusInternalServerError)
		return
	}
	hosts, err := w.accessibleHosts(r.Context(), op)
	if err != nil {
		w.logger.Error("list hosts", "error", err)
		http.Error(rw, "Failed to load dashboard", http.StatusInternalServerError)
		return
	}

	stats := computeStats(hosts, len(networks))

	recentHosts := hosts
	if len(recentHosts) > 10 {
		recentHosts = recentHosts[len(recentHosts)-10:]
	}

	w.renderForRequest(rw, r, "dashboard.html", map[string]any{
		"Active":      "dashboard",
		"Stats":       stats,
		"RecentHosts": buildHostViews(recentHosts, networks),
	})
}

func (w *Web) handlePartialStats(rw http.ResponseWriter, r *http.Request) {
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	networks, err := w.accessibleNetworks(r.Context(), op)
	if err != nil {
		w.logger.Error("list networks", "error", err)
		http.Error(rw, "Failed to load stats", http.StatusInternalServerError)
		return
	}
	hosts, err := w.accessibleHosts(r.Context(), op)
	if err != nil {
		w.logger.Error("list hosts", "error", err)
		http.Error(rw, "Failed to load stats", http.StatusInternalServerError)
		return
	}
	stats := computeStats(hosts, len(networks))
	w.renderForRequest(rw, r, "stats_partial.html", map[string]any{
		"Stats": stats,
	})
}

// --- Hosts ---

func (w *Web) handleHosts(rw http.ResponseWriter, r *http.Request) {
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	networks, err := w.accessibleNetworks(r.Context(), op)
	if err != nil {
		w.logger.Error("list networks", "error", err)
		http.Error(rw, "Failed to load hosts", http.StatusInternalServerError)
		return
	}
	hosts, err := w.accessibleHosts(r.Context(), op)
	if err != nil {
		w.logger.Error("list hosts", "error", err)
		http.Error(rw, "Failed to load hosts", http.StatusInternalServerError)
		return
	}

	w.renderForRequest(rw, r, "hosts.html", map[string]any{
		"Active": "hosts",
		"Hosts":  buildHostViews(hosts, networks),
	})
}

func (w *Web) handleHostNew(rw http.ResponseWriter, r *http.Request) {
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	networks, err := w.accessibleNetworks(r.Context(), op)
	if err != nil {
		w.logger.Error("list networks for host form", "error", err)
		http.Error(rw, "Failed to load networks", http.StatusInternalServerError)
		return
	}
	form := hostFormState{Kind: "agent"}
	w.renderForRequest(rw, r, "host_new.html", map[string]any{
		"Active":      "hosts",
		"Networks":    networks,
		"HasNetworks": len(networks) > 0,
		"Form":        form,
		"Error":       "",
	})
}

func (w *Web) handleHostCreate(rw http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(rw, "bad request", http.StatusBadRequest)
		return
	}
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}

	form := newHostFormState(r)
	if err := models.ValidateCertName("name", form.Name); err != nil {
		w.renderHostNewError(rw, r, form, err.Error())
		return
	}

	// Resolve the chosen network and check that the operator is allowed
	// to attach a host to it (issue #93). admins keep their existing
	// blanket access; users must own the CA that signs the network.
	//
	// A non-admin must pick a network: with no network there is no CA, and
	// a CAID-less host is invisible to its own creator (loadAccessibleHost
	// forbids blank CAID for non-admins) — an orphan that still burns an
	// enrollment token and pollutes admin dashboards.
	if form.NetworkID == "" && op.Role != "admin" {
		w.renderHostNewError(rw, r, form, "pick a network backed by a CA you own")
		return
	}
	var network *models.Network
	if networkID := form.NetworkID; networkID != "" {
		n, err := w.store.GetNetwork(r.Context(), networkID)
		if errors.Is(err, store.ErrNotFound) {
			w.renderHostNewError(rw, r, form, "network not found")
			return
		}
		if err != nil {
			w.logger.Error("get network for host create", "error", err)
			http.Error(rw, "Failed to load network", http.StatusInternalServerError)
			return
		}
		if op.Role != "admin" {
			if n.CAID == "" {
				w.renderHostNewError(rw, r, form, "this network is not tied to a CA you own — pick a network you created")
				return
			}
			ca, err := w.store.GetCA(r.Context(), n.CAID)
			if err != nil || ca.OwnerOperatorID != op.ID {
				w.renderHostNewError(rw, r, form, "this network is not tied to a CA you own — pick a network you created")
				return
			}
		}
		network = n
	}

	// Friendly fast-path for the name, alongside the one the IP rows get
	// below: resolve the collision before writing so the form comes back
	// with a reason. The store's UNIQUE guard still covers a lost race.
	networkID := form.NetworkID
	if networkID != "" {
		existing, err := conflictingHostName(r.Context(), w.store, networkID, form.Name, "")
		if err != nil {
			w.logger.Error("check host name", "error", err)
			http.Error(rw, "Failed to create host", http.StatusInternalServerError)
			return
		}
		if existing != nil {
			w.renderHostNewError(rw, r, form, duplicateHostNameMsg(form.Name))
			return
		}
	}

	// Validate NebulaIPs against the network if selected
	if len(form.NebulaIPs) > 0 && networkID != "" {
		perRowErrors := make(map[int]string)
		for i, ip := range form.NebulaIPs {
			if err := validateHostIPForNetwork(r.Context(), w.store, networkID, ip, ""); err != nil {
				perRowErrors[i] = err.Error()
			}
		}
		if len(perRowErrors) > 0 {
			form.NebulaIPErrors = perRowErrors
			w.renderHostNewError(rw, r, form, "one or more IP addresses are invalid")
			return
		}
	} else if len(form.NebulaIPs) > 0 {
		// Network not selected; just parse-check each IP
		perRowErrors := make(map[int]string)
		for i, ip := range form.NebulaIPs {
			if _, err := netip.ParseAddr(ip); err != nil {
				perRowErrors[i] = models.FriendlyAddrError("nebula_ip", ip)
			}
		}
		if len(perRowErrors) > 0 {
			form.NebulaIPErrors = perRowErrors
			w.renderHostNewError(rw, r, form, "one or more IP addresses are invalid")
			return
		}
	}

	if strings.TrimSpace(form.PublicIP) != "" {
		if _, err := netip.ParseAddr(form.PublicIP); err != nil {
			w.renderHostNewError(rw, r, form, models.FriendlyAddrError("public_ip", form.PublicIP))
			return
		}
	}

	var listenPort int
	if form.ListenPort != "" {
		var err error
		listenPort, err = strconv.Atoi(form.ListenPort)
		if err != nil {
			w.renderHostNewError(rw, r, form, "invalid listen_port: must be a number")
			return
		}
		if listenPort < 0 || listenPort > 65535 {
			w.renderHostNewError(rw, r, form, "listen_port must be between 0 and 65535")
			return
		}
	}
	role := models.HostRole(form.Role)
	if !models.ValidRole(role) {
		w.renderHostNewError(rw, r, form, "invalid role")
		return
	}
	if role == "" {
		role = models.HostRoleHost
	}

	groups := splitCommaList(form.Groups)
	if groups == nil {
		groups = []string{}
	}

	advanced, err := parseAdvancedFromForm(r)
	if err != nil {
		w.renderHostNewError(rw, r, form, err.Error())
		return
	}
	if err := models.ValidateHostAdvanced(advanced); err != nil {
		w.renderHostNewError(rw, r, form, err.Error())
		return
	}
	// After the advanced block is parsed: reachability covers the extra
	// endpoints peers dial as well as public_ip and listen_port.
	if err := models.ValidateRoleReachability(role, form.PublicIP, listenPort, advanced); err != nil {
		w.renderHostNewError(rw, r, form, err.Error())
		return
	}

	unsafeNetworks := splitCommaList(form.UnsafeNetworks)
	if err := models.ValidateUnsafeNetworks(unsafeNetworks, network.CIDRs); err != nil {
		w.renderHostNewError(rw, r, form, err.Error())
		return
	}

	kind := models.HostKind(form.Kind)
	if kind == "" {
		kind = models.HostKindAgent
	}
	if !models.ValidKind(kind) {
		w.renderHostNewError(rw, r, form, "invalid host kind")
		return
	}
	variant := models.HostVariant(form.Variant)
	if kind != models.HostKindMobile {
		variant = models.HostVariantNone
	}
	if !models.ValidVariant(variant) {
		w.renderHostNewError(rw, r, form, "invalid mobile variant")
		return
	}
	if err := models.ValidateMobileConstraints(kind, variant, role); err != nil {
		w.renderHostNewError(rw, r, form, err.Error())
		return
	}

	now := time.Now()
	host := &models.Host{
		ID:             uuid.NewV4().String(),
		NetworkID:      networkID,
		CAID:           networkCAID(network),
		Name:           form.Name,
		NebulaIPs:      form.NebulaIPs,
		Groups:         groups,
		UnsafeNetworks: unsafeNetworks,
		Role:           role,
		IsLighthouse:   role.Lighthouse(),
		IsRelay:        role.Relay(),
		PublicIP:       form.PublicIP,
		ListenPort:     listenPort,
		Status:         models.HostStatusPending,
		Kind:           kind,
		Variant:        variant,
		Advanced:       advanced,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := configinput.CheckGatedOverrides(nil, host); err != nil {
		w.renderHostNewError(rw, r, form, err.Error())
		return
	}

	// Mobile hosts don't use the agent enrollment flow — they get a
	// self-contained YAML bundle on creation, so no enrollment token is needed.
	if kind == models.HostKindMobile {
		if err := w.store.CreateHost(r.Context(), host); err != nil {
			if errors.Is(err, store.ErrMeshImportInProgress) {
				http.Error(rw, "Mesh import collection is in progress for this network", http.StatusConflict)
				return
			}
			if errors.Is(err, store.ErrDuplicateEntry) {
				w.renderHostNewError(rw, r, form, duplicateHostNameMsg(form.Name))
				return
			}
			w.logger.Error("create mobile host", "error", err)
			http.Error(rw, "Failed to create host", http.StatusInternalServerError)
			return
		}
		w.renderMobileBundle(rw, r, host)
		return
	}

	rawToken, err := bootstraptoken.Generate(bootstraptoken.PurposeEnrollment)
	if err != nil {
		w.logger.Error("generate enrollment token", "error", err)
		http.Error(rw, "Failed to create enrollment token", http.StatusInternalServerError)
		return
	}
	token := &models.EnrollmentToken{
		ID:        uuid.NewV4().String(),
		HostID:    host.ID,
		ExpiresAt: now.Add(w.tokenTTLFor(r.Context(), networkID)),
		CreatedAt: now,
	}
	if err := w.store.CreateHostAndToken(r.Context(), host, token, rawToken); err != nil {
		if errors.Is(err, store.ErrMeshImportInProgress) {
			http.Error(rw, "Mesh import collection is in progress for this network", http.StatusConflict)
			return
		}
		// A name already taken in this network is operator input, not a
		// server fault: route it through the same inline-error path as
		// every other field so the form comes back populated with the
		// reason, instead of the bare 500 that left operators unable to
		// tell a typo from an outage.
		if errors.Is(err, store.ErrDuplicateEntry) {
			w.renderHostNewError(rw, r, form, duplicateHostNameMsg(form.Name))
			return
		}
		w.logger.Error("create host and token", "error", err)
		http.Error(rw, "Failed to create host", http.StatusInternalServerError)
		return
	}

	w.renderForRequest(rw, r, "host_detail.html", map[string]any{
		"Active": "hosts",
		"Host":   host,
		"Token":  rawToken,
	})
}

// loadAccessibleHost adapts the common host read policy to the Web session
// and response. Mutating helpers can also use it to load the form state;
// blocking authorizes again inside the transaction instead.
func (w *Web) loadAccessibleHost(rw http.ResponseWriter, r *http.Request) (*models.Host, bool) {
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return nil, false
	}
	host, err := w.store.GetHostForOperator(r.Context(), op.ID, chi.URLParam(r, "id"))
	if w.writeHostOperationError(rw, r, err, "Internal Server Error") {
		return nil, false
	}
	return host, true
}

func (w *Web) handleHostDetail(rw http.ResponseWriter, r *http.Request) {
	host, ok := w.loadAccessibleHost(rw, r)
	if !ok {
		return
	}

	w.renderForRequest(rw, r, "host_detail.html", map[string]any{
		"Active":         "hosts",
		"Host":           host,
		"HostDNS":        w.hostDNSView(r.Context(), host),
		"ConfigDelivery": w.configDeliveryLabel(r.Context(), host),
	})
}

func (w *Web) handleHostReenroll(rw http.ResponseWriter, r *http.Request) {
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	ctx := r.Context()
	host, err := w.store.GetHostForOperator(ctx, op.ID, chi.URLParam(r, "id"))
	if w.writeHostOperationError(rw, r, err, "Failed to load host") {
		return
	}
	if !host.CanReenroll() {
		http.Error(rw, "Host cannot be re-enrolled", http.StatusConflict)
		return
	}
	token, err := bootstraptoken.Generate(bootstraptoken.PurposeEnrollment)
	if err != nil {
		http.Error(rw, "Failed to generate enrollment token", http.StatusInternalServerError)
		return
	}
	expires := time.Now().Add(w.tokenTTLFor(ctx, host.NetworkID))
	err = w.store.CreateReenrollmentTokenForOperator(ctx, op.ID, host, token, expires)
	if errors.Is(err, store.ErrIssuanceNotAllowed) {
		http.Error(rw, "Host cannot be re-enrolled", http.StatusConflict)
		return
	}
	if w.writeHostOperationError(rw, r, err, "Failed to issue enrollment token") {
		return
	}
	w.renderForRequest(rw, r, "host_detail.html", map[string]any{
		"Active":         "hosts",
		"Host":           host,
		"Token":          token,
		"TokenExpiresAt": expires.UTC(),
	})
}

func (w *Web) handleHostEdit(rw http.ResponseWriter, r *http.Request) {
	host, ok := w.loadAccessibleHost(rw, r)
	if !ok {
		return
	}

	// Load network for CIDR display and validation
	network, err := w.store.GetNetwork(r.Context(), host.NetworkID)
	if err != nil {
		w.logger.Error("get network for edit form", "error", err)
		http.Error(rw, "Failed to load network", http.StatusInternalServerError)
		return
	}

	w.renderForRequest(rw, r, "host_edit.html", map[string]any{
		"Active":  "hosts",
		"Host":    host,
		"Network": network,
		"Form":    hostFormStateFromHost(host),
		"Error":   "",
	})
}

func (w *Web) handleHostUpdate(rw http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(rw, "bad request", http.StatusBadRequest)
		return
	}
	// op is fetched up front because the audit entry below needs op.Username;
	// loadAccessibleHost performs the host.CAID ownership gate.
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}

	host, ok := w.loadAccessibleHost(rw, r)
	if !ok {
		return
	}
	if rejectWebImportingHost(rw, host) {
		return
	}

	form := newHostFormState(r)
	form.NetworkID = host.NetworkID // Force to current network

	// Load network for CIDR and error re-render
	network, err := w.store.GetNetwork(r.Context(), host.NetworkID)
	if err != nil {
		w.logger.Error("get network for update", "error", err)
		http.Error(rw, "Failed to load network", http.StatusInternalServerError)
		return
	}

	// Validation pipeline
	name := strings.TrimSpace(form.Name)
	if err := models.ValidateCertName("name", name); err != nil {
		w.renderHostEditError(rw, r, host, network, form, err.Error())
		return
	}

	if existing, err := conflictingHostName(r.Context(), w.store, host.NetworkID, name, host.ID); err != nil {
		w.logger.Error("check host name", "error", err)
		http.Error(rw, "Failed to update host", http.StatusInternalServerError)
		return
	} else if existing != nil {
		w.renderHostEditError(rw, r, host, network, form, duplicateHostNameMsg(name))
		return
	}

	// Validate NebulaIPs
	if len(form.NebulaIPs) == 0 {
		w.renderHostEditError(rw, r, host, network, form, "at least one IP address is required")
		return
	}
	perRowErrors := make(map[int]string)
	for i, ip := range form.NebulaIPs {
		if err := validateHostIPForNetwork(r.Context(), w.store, host.NetworkID, ip, host.ID); err != nil {
			perRowErrors[i] = err.Error()
		}
	}
	if len(perRowErrors) > 0 {
		form.NebulaIPErrors = perRowErrors
		w.renderHostEditError(rw, r, host, network, form, "one or more IP addresses are invalid")
		return
	}

	if strings.TrimSpace(form.PublicIP) != "" {
		if _, err := netip.ParseAddr(form.PublicIP); err != nil {
			w.renderHostEditError(rw, r, host, network, form, models.FriendlyAddrError("public_ip", form.PublicIP))
			return
		}
	}

	var listenPort int
	if form.ListenPort != "" {
		var err error
		listenPort, err = strconv.Atoi(form.ListenPort)
		if err != nil {
			w.renderHostEditError(rw, r, host, network, form, "invalid listen_port: must be a number")
			return
		}
		if listenPort < 0 || listenPort > 65535 {
			w.renderHostEditError(rw, r, host, network, form, "listen_port must be between 0 and 65535")
			return
		}
	}

	role := models.HostRole(form.Role)
	if !models.ValidRole(role) {
		w.renderHostEditError(rw, r, host, network, form, "invalid role")
		return
	}
	if role == "" {
		role = models.HostRoleHost
	}

	groups := splitCommaList(form.Groups)
	if groups == nil {
		groups = []string{}
	}

	advanced, err := parseAdvancedFromForm(r)
	if err != nil {
		w.renderHostEditError(rw, r, host, network, form, err.Error())
		return
	}
	if err := models.ValidateHostAdvanced(advanced); err != nil {
		w.renderHostEditError(rw, r, host, network, form, err.Error())
		return
	}
	// After the advanced block is parsed: reachability covers the extra
	// endpoints peers dial as well as public_ip and listen_port.
	if err := models.ValidateRoleReachability(role, form.PublicIP, listenPort, advanced); err != nil {
		w.renderHostEditError(rw, r, host, network, form, err.Error())
		return
	}

	unsafeNetworks := splitCommaList(form.UnsafeNetworks)
	if err := models.ValidateUnsafeNetworks(unsafeNetworks, network.CIDRs); err != nil {
		w.renderHostEditError(rw, r, host, network, form, err.Error())
		return
	}

	// Snapshot for diff computation
	before := *host
	if host.Advanced != nil {
		beforeAdv := *host.Advanced
		before.Advanced = &beforeAdv
	}

	// Merge form into host
	host.Name = name
	host.NebulaIPs = form.NebulaIPs
	host.Groups = groups
	host.UnsafeNetworks = unsafeNetworks
	host.Role = role
	host.IsLighthouse = role.Lighthouse()
	host.IsRelay = role.Relay()
	host.PublicIP = form.PublicIP
	host.ListenPort = listenPort
	host.Advanced = advanced
	if err := configinput.CheckGatedOverrides(&before, host); err != nil {
		w.renderHostEditError(rw, r, &before, network, form, err.Error())
		return
	}

	// Compute diff
	jsonDiff, hasChanges, err := models.HostDiff(&before, host)
	if err != nil {
		w.logger.Error("compute host diff", "error", err)
		http.Error(rw, "Failed to compute changes", http.StatusInternalServerError)
		return
	}

	// Idempotent: no changes means success redirect (no audit entry)
	if !hasChanges {
		http.Redirect(rw, r, "/ui/hosts/"+host.ID, http.StatusSeeOther) // #nosec G710 -- same-origin redirect: host.ID is a server-generated UUID, hardcoded /ui/hosts/ prefix keeps Location on the current host
		return
	}

	// Persist, schedule a cert re-issuance if a cert-bound field moved, and
	// bump the network config version when the edit changes what peers
	// render (role, lighthouse endpoints). config_version reset and the
	// pending-rekey flag commit inside UpdateHost (SEC-PERSIST-001).
	if err := store.ApplyHostEdit(r.Context(), w.store, w.logger, &before, host); err != nil {
		// The fast-path above answered any collision visible at request time,
		// so reaching the store's UNIQUE(network_id, name) guard means another
		// writer claimed the name in between. Still the operator's to fix.
		if errors.Is(err, store.ErrDuplicateEntry) {
			w.renderHostEditError(rw, r, host, network, form, duplicateHostNameMsg(host.Name))
			return
		}
		w.logger.Error("update host", "error", err)
		http.Error(rw, "Failed to update host", http.StatusInternalServerError)
		return
	}

	// Audit entry
	if err := w.store.AddAuditEntry(r.Context(), op.Username, "host.update", host.ID, string(jsonDiff)); err != nil {
		w.logger.Error("add audit entry", "error", err)
	}

	http.Redirect(rw, r, "/ui/hosts/"+host.ID, http.StatusSeeOther) // #nosec G710 -- same-origin redirect: host.ID is a server-generated UUID, hardcoded /ui/hosts/ prefix keeps Location on the current host
}

func (w *Web) handleHostBlock(rw http.ResponseWriter, r *http.Request) {
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	_, err := w.store.BlockHostForOperator(r.Context(), op.ID, chi.URLParam(r, "id"), "blocked via UI")
	if w.writeHostOperationError(rw, r, err, "Failed to block host") {
		return
	}

	rw.Header().Set("HX-Redirect", "/ui/hosts")
	rw.WriteHeader(http.StatusOK)
}

func (w *Web) writeHostOperationError(rw http.ResponseWriter, r *http.Request, err error, message string) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, store.ErrNotFound):
		http.NotFound(rw, r)
	case errors.Is(err, store.ErrHostAccessDenied):
		http.Error(rw, "Forbidden", http.StatusForbidden)
	case errors.Is(err, store.ErrHostImportInProgress):
		http.Error(rw, "Host is managed by an active mesh import", http.StatusConflict)
	default:
		w.logger.Error("host operation", "error", err)
		http.Error(rw, message, http.StatusInternalServerError)
	}
	return true
}

func (w *Web) handleHostDelete(rw http.ResponseWriter, r *http.Request) {
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	// Authorize and mutate in one store transaction, as handleHostBlock does,
	// so an owner disabled mid-request cannot commit the delete.
	if _, err := w.store.DeleteHostForOperator(r.Context(), op.ID, chi.URLParam(r, "id"), "deleted via UI"); err != nil {
		w.writeHostOperationError(rw, r, err, "Failed to delete host")
		return
	}

	rw.Header().Set("HX-Redirect", "/ui/hosts")
	rw.WriteHeader(http.StatusOK)
}

// networkCAID extracts CAID from a (possibly nil) network. Nil network
// happens when the operator submits an empty network_id; the host create
// path falls through to its own validation in that case.
func networkCAID(n *models.Network) string {
	if n == nil {
		return ""
	}
	return n.CAID
}

// --- Networks ---

func (w *Web) handleNetworks(rw http.ResponseWriter, r *http.Request) {
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}
	networks, err := w.accessibleNetworks(r.Context(), op)
	if err != nil {
		w.logger.Error("list networks", "error", err)
		http.Error(rw, "Failed to load networks", http.StatusInternalServerError)
		return
	}
	cas, err := w.accessibleActiveCAs(r.Context(), op)
	if err != nil {
		w.logger.Error("list cas for networks page", "error", err)
		http.Error(rw, "Failed to load networks", http.StatusInternalServerError)
		return
	}
	form := networkFormState{CIDRErrors: make(map[int]string)}
	showCreate := false
	if requestedCAID := strings.TrimSpace(r.URL.Query().Get("ca_id")); requestedCAID != "" {
		for _, ca := range cas {
			if ca.ID != requestedCAID {
				continue
			}
			form.CAID = ca.ID
			form.CIDRs = caNetworkConstraints(ca)
			showCreate = true
			break
		}
	}
	w.renderForRequest(rw, r, "networks.html", map[string]any{
		"Active":     "networks",
		"Networks":   w.buildNetworkViews(r.Context(), networks),
		"CAs":        cas,
		"HasCAs":     len(cas) > 0,
		"IsAdmin":    op.Role == "admin",
		"Form":       form,
		"Error":      "",
		"ShowCreate": showCreate,
	})
}

func caNetworkConstraints(ca *models.CA) []string {
	if ca == nil || strings.TrimSpace(ca.CertPEM) == "" {
		return nil
	}
	certificate, _, err := cert.UnmarshalCertificateFromPEM([]byte(ca.CertPEM))
	if err != nil || !certificate.IsCA() {
		return nil
	}
	networks := certificate.Networks()
	constraints := make([]string, 0, len(networks))
	for _, network := range networks {
		constraints = append(constraints, network.Masked().String())
	}
	return constraints
}

func (w *Web) handleNetworkCreate(rw http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(rw, "bad request", http.StatusBadRequest)
		return
	}
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Redirect(rw, r, "/ui/login", http.StatusSeeOther)
		return
	}

	form := newNetworkFormState(r)

	cas, err := w.accessibleActiveCAs(r.Context(), op)
	if err != nil {
		w.logger.Error("list cas for network create", "error", err)
		http.Error(rw, "Failed to load CAs", http.StatusInternalServerError)
		return
	}
	// All operators (including admins) must own at least one active CA.
	// Enforces SEC-PERSIST-001: never persist an empty ca_id. Startup invariant
	// CountEmptyCAIDRows (serve.go:134-140) rejects empty ca_id rows at restart.
	if len(cas) == 0 {
		w.renderNetworksError(rw, r, form, cas, "You must create a CA before adding a network. Open the CAs page to mint one.")
		return
	}

	if form.Name == "" || len(form.CIDRs) == 0 {
		w.renderNetworksError(rw, r, form, cas, "name and at least one CIDR are required")
		return
	}
	// Validate each CIDR
	perRowErrors := make(map[int]string)
	for i, cidr := range form.CIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			perRowErrors[i] = models.FriendlyPrefixError("cidrs", cidr)
		}
	}
	if len(perRowErrors) > 0 {
		form.CIDRErrors = perRowErrors
		w.renderNetworksError(rw, r, form, cas, "one or more CIDRs are invalid")
		return
	}

	caID := form.CAID
	if caID == "" {
		if len(cas) != 1 {
			w.renderNetworksError(rw, r, form, cas, "pick a CA to sign certificates for this network")
			return
		}
		caID = cas[0].ID
	}
	if caID != "" && !containsCAID(cas, caID) {
		w.renderNetworksError(rw, r, form, cas, "selected CA is not accessible to you")
		return
	}
	// Validate before CreateNetwork, so a rejected value leaves no network.
	hostDNS, err := form.DNS.settings()
	if err != nil {
		w.renderNetworksError(rw, r, form, cas, err.Error())
		return
	}

	network := &models.Network{
		ID:        uuid.NewV4().String(),
		Name:      form.Name,
		CIDRs:     form.CIDRs,
		CAID:      caID,
		CreatedAt: time.Now(),
	}

	if err := w.store.CreateNetwork(r.Context(), network); err != nil {
		if errors.Is(err, store.ErrMeshImportInProgress) {
			http.Error(rw, "Mesh import collection is in progress for this CA", http.StatusConflict)
			return
		}
		w.logger.Error("create network", "error", err)
		http.Error(rw, "Failed to create network", http.StatusInternalServerError)
		return
	}

	_ = w.store.AddAuditEntry(r.Context(), op.Username, "network.create", network.ID, network.Name)
	if hostDNS.Enabled() {
		if err := w.saveNetworkHostDNS(r.Context(), op.Username, network.ID, hostDNS); err != nil {
			w.logger.Error("save host dns for new network", "network", network.ID, "error", err)
			http.Error(rw, "Network created, but host DNS was not saved; set it on the networks page", http.StatusInternalServerError)
			return
		}
	}
	http.Redirect(rw, r, "/ui/networks", http.StatusSeeOther)
}

func (w *Web) handleGenerateMobileBundle(rw http.ResponseWriter, r *http.Request) {
	host, ok := w.loadAccessibleHost(rw, r)
	if !ok {
		return
	}
	if rejectWebImportingHost(rw, host) {
		return
	}

	// Verify host is mobile. Checked after the ownership gate so a non-owner
	// cannot probe another tenant's host kind.
	if host.Kind != models.HostKindMobile {
		http.Error(rw, "Host is not a mobile host", http.StatusBadRequest)
		return
	}

	w.renderMobileBundle(rw, r, host)
}

func rejectWebImportingHost(rw http.ResponseWriter, host *models.Host) bool {
	if host.Status != models.HostStatusImporting {
		return false
	}
	http.Error(rw, "Host is managed by an active mesh import", http.StatusConflict)
	return true
}

// renderMobileBundle builds a fresh certificate + YAML bundle for the given
// mobile host and renders host_mobile_bundle.html with the QR code. The private
// key inside the bundle is shown only once, so the response is marked no-store.
// Called from handleGenerateMobileBundle (explicit regenerate button) and from
// handleHostCreate (initial creation of a mobile host).
func (w *Web) renderMobileBundle(rw http.ResponseWriter, r *http.Request, host *models.Host) {
	bundle, err := mobilebundle.Build(r.Context(), w.store, w.caResolver, host)
	if err != nil {
		// Durable revocation (GHSA-339v-266x-79xr): a blocked host or a disabled
		// operator's host must not get a fresh mobile cert.
		if errors.Is(err, revocation.ErrHostBlocked) || errors.Is(err, revocation.ErrOperatorDisabled) || errors.Is(err, store.ErrCARetired) {
			http.Error(rw, "Mobile bundle denied: "+err.Error(), http.StatusForbidden)
			return
		}
		w.logger.Error("build mobile bundle", "error", err)
		http.Error(rw, fmt.Sprintf("Failed to generate bundle: %v", err), http.StatusInternalServerError)
		return
	}
	qrSVG, qrErr := renderQRSVG(string(bundle))
	downloadHref := "data:application/yaml;base64," + base64.StdEncoding.EncodeToString(bundle)
	rw.Header().Set("Cache-Control", "no-store")
	// QRSVG is server-rendered from the QR encoder library; DownloadHref is a
	// server-built data: URL of base64-encoded server bundle. Neither carries
	// user-controlled input.
	w.renderForRequest(rw, r, "host_mobile_bundle.html", map[string]any{
		"Host":         host,
		"YAML":         string(bundle),
		"QRSVG":        template.HTML(qrSVG), // #nosec G203 -- qrSVG is produced by renderQRSVG (internal/web/qr.go) from a fixed SVG template + ints; no user-controlled string interpolation
		"QRError":      qrErr,
		"DownloadHref": template.URL(downloadHref), // #nosec G203 -- downloadHref is "data:application/yaml;base64," + base64(server-built bundle); prefix is hardcoded and base64 cannot inject scheme characters
		"Active":       "hosts",
	})
}
