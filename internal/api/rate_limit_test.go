package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/forgekeep/nebula-mesh/internal/ratelimit"
)

func TestRateLimit_SEC_AVAIL_002_RejectsBeforeHandler(t *testing.T) {
	s := &Server{limiter: ratelimit.New(ratelimit.Config{
		Enabled: true,
		Groups:  map[string]ratelimit.GroupConfig{"api": {Burst: 1}},
	})}
	calls := 0
	handler := s.rateLimitMiddleware("api")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, tc := range []struct {
		peer   string
		status int
		calls  int
	}{
		{"192.0.2.1:1234", http.StatusNoContent, 1},
		{"192.0.2.1:1235", http.StatusTooManyRequests, 1},
		{"192.0.2.2:1234", http.StatusNoContent, 2},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = tc.peer
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.status || calls != tc.calls {
			t.Fatalf("%s: status=%d handler calls=%d, want %d and %d", tc.peer, rec.Code, calls, tc.status, tc.calls)
		}
	}
}
