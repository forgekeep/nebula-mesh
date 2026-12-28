package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The hosts of a network with an unusable policy stop receiving configs, and
// the policy is only visible through the API, so the page has to say it.
func TestNetworks_ShowsUnusableFirewall(t *testing.T) {
	w, s := newTestWeb(t)
	cookies := loginSession(t, w)
	seedPlainNetwork(t, s)
	page := func() string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/ui/networks", nil)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		w.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("networks page: %d", rec.Code)
		}
		return rec.Body.String()
	}

	const message = "network firewall policy cannot be rendered"
	for policy, unusable := range map[string]bool{
		`{"inbound":[{"port":"+443","proto":"tcp","group":"web"}],"outbound":[]}`:  false,
		`{"inbound":[{"port":"70000","proto":"tcp","group":"web"}],"outbound":[]}`: true,
	} {
		if err := s.SetNetworkConfig(context.Background(), "n-dns", "firewall", policy); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(page(), message); got != unusable {
			t.Errorf("policy %s: page shows the error = %v, want %v", policy, got, unusable)
		}
	}
}
