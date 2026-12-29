package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/mostlygeek/llama-swap/internal/auth"
	"github.com/mostlygeek/llama-swap/internal/auth/grant"
	"github.com/mostlygeek/llama-swap/internal/chain"
	"github.com/mostlygeek/llama-swap/internal/config"
	"github.com/mostlygeek/llama-swap/internal/logmon"
	"github.com/mostlygeek/llama-swap/internal/swaputil"
	"github.com/mostlygeek/llama-swap/internal/tailcat"
)

// principalKind is how a request authenticated (contract 4.2).
type principalKind int

const (
	principalNone   principalKind = iota
	principalLegacy               // an entry of the config's apiKeys
	principalKey                  // a scoped API key from the auth store
	principalAdmin                // a valid admin session cookie
)

// principal is resolved once per request. key is set only for principalKey.
type principal struct {
	kind principalKind
	key  auth.KeyInfo
}

type principalContextKey struct{}

func principalFrom(ctx context.Context) principal {
	p, _ := ctx.Value(principalContextKey{}).(principal)
	return p
}

// routeClass groups routes that share an access rule (contract 4.3).
type routeClass int

const (
	classUI            routeClass = iota
	classAdmin                    // /api/admin/*
	classOps                      // /api/* (non-admin), /logs, /metrics, ...
	classInference                // model-dispatched and /upstream/* routes
	classInferenceList            // /v1/models and /models
)

func (s *Server) adminConfigured() bool {
	return s.admin.Auth != nil && s.admin.Auth.AdminConfigured()
}

func (s *Server) keysConfigured() bool {
	return s.admin.Auth != nil && s.admin.Auth.KeysConfigured()
}

// authEnforced reports whether any credential exists. When none does, every
// route is open except /api/admin/*.
func (s *Server) authEnforced() bool {
	return len(s.cfg.RequiredAPIKeys) > 0 || s.keysConfigured() || s.adminConfigured()
}

// resolvePrincipal finds the caller: an admin session cookie, else a legacy
// apiKeys entry (constant time), else a scoped key from the auth store.
func (s *Server) resolvePrincipal(r *http.Request) principal {
	if s.admin.Auth != nil {
		if c, err := r.Cookie(auth.SessionCookieName); err == nil {
			if _, ok := s.admin.Auth.Session(r.Context(), c.Value); ok {
				return principal{kind: principalAdmin}
			}
		}
	}

	provided := swaputil.ExtractAPIKey(r)
	if provided == "" {
		return principal{}
	}
	for _, key := range s.cfg.RequiredAPIKeys {
		if subtle.ConstantTimeCompare([]byte(provided), []byte(key)) == 1 {
			return principal{kind: principalLegacy}
		}
	}
	if s.admin.Auth != nil {
		if info, ok := s.admin.Auth.ResolveKey(provided); ok {
			return principal{kind: principalKey, key: info}
		}
	}
	return principal{}
}

// principalMiddleware attaches the caller to the request context. A cookie
// session on an unsafe method must carry the CSRF header.
func (s *Server) principalMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := s.resolvePrincipal(r)
		if p.kind == principalAdmin && isUnsafeMethod(r.Method) &&
			r.Header.Get(auth.CSRFHeader) != auth.CSRFHeaderValue {
			writeAccessError(w, http.StatusForbidden, "missing CSRF header", false)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalContextKey{}, p)))
	})
}

// accessGate enforces the access decision table for one route class.
func (s *Server) accessGate(class routeClass) chain.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if status, message, basic := s.accessDenial(class, r); status != 0 {
				writeAccessError(w, status, message, basic)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// CreateAuthMiddleware returns middleware that runs the auth hooks in order.
// The first hook to allow the request lets it through, carrying that hook's
// Identity, grants included. A request no hook allows gets a 401, and a hook error a 500.
//
// Each hook gets its own Identity, so what a hook that didn't allow the
// request recorded, grants included, never reaches the handlers.
//
// After a hook allows a request with a Basic credential, the cross-site
// check below still applies: the browser may have attached that credential
// to a request another site started.
//
// Then every grant hook runs and adds the grants of what matched, before the
// Identity is sealed. Grant hooks never let in a request the chain refused.
//
// authMiddleware wraps CreateAuthMiddleware with the fork's admin gate.
// When an admin account (or scoped keys) is configured, the hook chain's
// allow hook must not admit unauthenticated requests: the access decision
// table denies them here (401, no Basic challenge when admin is set up),
// and scoped keys are denied operator routes. Without an admin account the
// hook chain decides alone, exactly as upstream.
func (s *Server) authMiddleware() chain.Middleware {
	inner := CreateAuthMiddleware(s.authHooks, s.grantHooks, s.uiSessions, s.logs.ProxyLogs)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if s.admin.Auth != nil && s.authEnforced() {
				p := principalFrom(r.Context())
				// No principal while auth is enforced: reject before the
				// hook chain can allow it. Public routes never reach here.
				if p.kind == principalNone {
					if s.adminConfigured() {
						writeAccessError(w, http.StatusUnauthorized, "unauthorized: admin login required", false)
					} else if len(s.cfg.RequiredAPIKeys) > 0 {
						writeAccessError(w, http.StatusUnauthorized, "unauthorized: invalid or missing API key", true)
					} else {
						writeAccessError(w, http.StatusUnauthorized, "unauthorized: invalid or missing API key", false)
					}
					return
				}
				// A scoped key must not be admitted by the hook chain
				// (the allow hook would grant it full access): inject its
				// scoped grants directly. Operator routes then 403 on the
				// grant check, inference is limited to its models.
				if p.kind == principalKey {
					id := &auth.Identity{}
					id.Grants().Set(grant.Inference)
					for _, m := range p.key.Models {
						id.Grants().Set(grant.Model(m))
					}
					next.ServeHTTP(w, r.WithContext(auth.NewContext(r.Context(), id)))
					return
				}
			}
			inner(next).ServeHTTP(w, r)
		})
	}
}

// sessions reads the UI's session cookie; nil means ui.session's defaults.
func CreateAuthMiddleware(hooks []auth.Hook, grantHooks []auth.GrantHook, sessions *uiSessions, logger *logmon.Monitor) chain.Middleware {
	if sessions == nil {
		sessions = newUISessions(config.UISessionConfig{})
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r, credentials := sessions.authRequests(r)
			tailcatNode, _ := tailcat.NodeKeyFromContext(r.Context())
			for _, h := range hooks {
				id := &auth.Identity{}
				id.SetTailcatNode(tailcatNode)
				d, err := h.Auth(credentials, id)
				if err != nil {
					logger.Errorf("auth.%s failed on %s %s: %v", h.Name(), r.Method, r.URL.Path, err)
					swaputil.SendResponse(w, r, http.StatusInternalServerError, "internal error: auth check failed")
					return
				}
				if d != auth.Allow {
					logger.Debugf("auth.%s: %s %s %s", h.Name(), d, r.Method, r.URL.Path)
					continue
				}
				logger.Debugf("auth.%s: allow %s %s (credential: %s, subject: %q, tailcat: %q, grants: %s)", h.Name(), r.Method, r.URL.Path, id.Credential(), id.Subject(), id.TailcatNode(), id.Grants())
				if id.Credential() == auth.CredentialBasic && isCrossSiteBasicAuth(r) {
					swaputil.SendResponse(w, r, http.StatusForbidden, "forbidden: cross-site request with browser credentials")
					return
				}
				for _, p := range grantHooks {
					bag, err := p.Grants(r, id)
					if err != nil {
						logger.Errorf("%s failed on %s %s: %v", p.Name(), r.Method, r.URL.Path, err)
						swaputil.SendResponse(w, r, http.StatusInternalServerError, "internal error: grant check failed")
						return
					}
					if bag != nil {
						logger.Debugf("%s: match %s %s (adds: %s)", p.Name(), r.Method, r.URL.Path, bag)
						id.Grants().Merge(bag)
					}
				}
				r = r.WithContext(auth.NewContext(r.Context(), id))
				auth.StripUngrantedHeaderFlags(r)
				next.ServeHTTP(w, r)
				return
			}

			// The hook chain models API keys only. An admin session, a legacy
			// apiKeys entry, or a scoped key is resolved by
			// principalMiddleware before the mux runs; admit it rather than
			// refusing it. Admin and legacy principals get full access; a
			// scoped key gets inference for its models only, so the route
			// grant check still keeps it out of operator routes.
			if p := principalFrom(r.Context()); p.kind != principalNone {
				id := &auth.Identity{}
				if p.kind == principalKey {
					id.Grants().Set(grant.Inference)
					for _, m := range p.key.Models {
						id.Grants().Set(grant.Model(m))
					}
				} else {
					for _, g := range grant.FullAccess {
						id.Grants().Set(g)
					}
				}
				next.ServeHTTP(w, r.WithContext(auth.NewContext(r.Context(), id)))
				return
			}

			logger.Infof("unauthorized: %s %s from %s", r.Method, r.URL.Path, r.RemoteAddr)
			challenge := `Basic realm="llama-swap"`
			if r.Header.Get(uiRequestHeader) == "1" || r.URL.Path == uiSessionPath ||
				r.Header.Get("Sec-Fetch-Mode") != "" ||
				(r.Header.Get("Origin") != "" && swaputil.IsWebSocketUpgrade(r)) {
				challenge = `Bearer realm="llama-swap"`
			}
			w.Header().Set("WWW-Authenticate", challenge)
			swaputil.SendResponse(w, r, http.StatusUnauthorized, "unauthorized: invalid or missing API key")
		})
	}
}

// accessDenial returns the status to reject with, or 0 to allow the request.
// basic adds a WWW-Authenticate Basic challenge to the rejection.
func (s *Server) accessDenial(class routeClass, r *http.Request) (status int, message string, basic bool) {
	p := principalFrom(r.Context())

	if class == classAdmin {
		if isPublicAdminRoute(r) || p.kind == principalAdmin {
			return 0, "", false
		}
		if p.kind == principalNone {
			return http.StatusUnauthorized, "unauthorized: admin session required", false
		}
		return http.StatusForbidden, "forbidden: admin session required", false
	}

	switch p.kind {
	case principalAdmin, principalLegacy:
		return 0, "", false
	case principalKey:
		switch class {
		case classInferenceList:
			return 0, "", false
		case classInference:
			model, ok := requestedModel(s.cfg, r)
			if ok && keyAllowsModel(s.cfg, p.key.Models, model) {
				return 0, "", false
			}
			return http.StatusForbidden, "forbidden: API key not permitted for this model", false
		}
		return http.StatusForbidden, "forbidden: API key not permitted for this route", false
	}

	// No principal.
	if class == classUI {
		if !s.authEnforced() || s.adminConfigured() {
			return 0, "", false
		}
		return http.StatusUnauthorized, "unauthorized: invalid or missing API key", len(s.cfg.RequiredAPIKeys) > 0
	}
	if !s.authEnforced() {
		return 0, "", false
	}
	if s.adminConfigured() {
		// A session cookie is the only credential the admin account accepts,
		// and a browser cannot turn a Basic challenge into one. Challenging
		// anyway makes the UI pop a credential dialog that nothing can
		// satisfy; the client-side gate sends the caller to the login form
		// instead.
		return http.StatusUnauthorized, "unauthorized: admin login required", false
	}
	return http.StatusUnauthorized, "unauthorized: invalid or missing API key", true
}

// isPublicAdminRoute reports the /api/admin/ routes that need no session.
func isPublicAdminRoute(r *http.Request) bool {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/admin/session":
		return true
	case r.Method == http.MethodPost && (r.URL.Path == "/api/admin/setup" || r.URL.Path == "/api/admin/login"):
		return true
	}
	return false
}

// requestedModel returns the model a request asks for, read before any
// profile, selector, or rewrite. /upstream/<model>/... takes it from the path.
func requestedModel(cfg config.Config, r *http.Request) (string, bool) {
	if strings.HasPrefix(r.URL.Path, "/upstream/") {
		name, _, _, found := swaputil.FindModelInPath(cfg, "/"+r.PathValue("upstreamPath"))
		return name, found
	}
	model, err := swaputil.ExtractModel(r)
	return model, err == nil && model != ""
}

// keyAllowsModel applies contract 4.5: "*" allows everything, otherwise the
// requested name or its configured base model must be listed.
func keyAllowsModel(cfg config.Config, models []string, name string) bool {
	if slices.Contains(models, "*") || slices.Contains(models, name) {
		return true
	}
	base, found := cfg.ResolveBaseModel(name)
	return found && slices.Contains(models, base)
}

func isUnsafeMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

func writeAccessError(w http.ResponseWriter, status int, message string, basic bool) {
	if basic {
		w.Header().Set("WWW-Authenticate", `Basic realm="llama-swap"`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": message})
}

// isCrossSiteBasicAuth reports a request that carries Basic credentials and
// that another site started (GHSA-g4gp-qf3f-4x4w). After a user logs in through
// the browser's Basic-auth prompt, the browser attaches those credentials to
// every request to this host, including image loads and form posts started by
// any other web page. CORS keeps that page from reading responses, but the
// request still runs (unload, pause, a generation).
//
// Bearer and x-api-key credentials cannot be attached by another page without
// a CORS preflight, so they are not affected, nor are non-browser clients,
// which send neither Sec-Fetch-Site nor Origin.
func isCrossSiteBasicAuth(r *http.Request) bool {
	scheme, _, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "basic") {
		return false
	}

	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return false
	case "cross-site", "same-site":
		// A link from another site to the UI is fine; it only renders pages.
		if r.Method == http.MethodGet && r.Header.Get("Sec-Fetch-Mode") == "navigate" &&
			(r.URL.Path == "/ui" || strings.HasPrefix(r.URL.Path, "/ui/")) {
			return false
		}
		return true
	}

	// Browsers without Fetch Metadata: compare Origin with Host on requests
	// that change state.
	origin := r.Header.Get("Origin")
	if origin == "" || r.Method == http.MethodGet || r.Method == http.MethodHead {
		return false
	}
	u, err := url.Parse(origin)
	return err != nil || !strings.EqualFold(u.Host, r.Host)
}

// CreateRequestContextMiddleware returns middleware that extracts model and
// auth info from the request into the context. Requests where no model can be
// identified are rejected with a 404, and bodies over the size cap with a 413.
//
// JSON and multipart bodies without a Content-Length are first read here, so
// this is where their size cap is usually hit.
func CreateRequestContextMiddleware(cfg config.Config) chain.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r = markInflightStart(r)
			data, err := swaputil.FetchContext(r, cfg)
			if err != nil {
				if bodyErr := bodyTooLargeFrom(err); bodyErr != nil {
					swaputil.SendResponse(w, r, bodyErr.status, bodyErr.message)
					return
				}
				swaputil.SendError(w, r, swaputil.ErrNoModelInContext)
				return
			}
			_ = data
			next.ServeHTTP(w, r)
		})
	}
}
