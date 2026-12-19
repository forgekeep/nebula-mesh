package web

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/forgekeep/nebula-mesh/internal/models"
	"github.com/forgekeep/nebula-mesh/internal/store"
)

// Suggestions do not reserve addresses. Host creation and the edit handler
// recheck them on save, so a concurrent claim surfaces as a form conflict.
func (w *Web) handleHostAvailableIP(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Cache-Control", "no-store")
	host, ok := w.loadAccessibleHost(rw, r)
	if !ok {
		return
	}
	network, err := w.store.GetNetwork(r.Context(), host.NetworkID)
	if err != nil || host.NetworkID == "" {
		http.Error(rw, "Failed to load network", http.StatusInternalServerError)
		return
	}
	filter := store.HostFilter{NetworkID: host.NetworkID}
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Error(rw, "Forbidden", http.StatusForbidden)
		return
	}
	if op.Role != "admin" {
		if network.CAID == "" || network.CAID != host.CAID {
			http.Error(rw, "Forbidden", http.StatusForbidden)
			return
		}
		filter.CAIDs = []string{host.CAID}
	}
	w.serveAvailableIP(rw, r, network, filter)
}

// handleNewHostAvailableIP serves the New Host form, which has no host ID.
// Authorization mirrors host creation: admins may use any network and other
// operators need a network backed by a CA they own. SEC-TENANT-001.
func (w *Web) handleNewHostAvailableIP(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Cache-Control", "no-store")
	op := w.session.CurrentOperator(r)
	if op == nil {
		http.Error(rw, "Forbidden", http.StatusForbidden)
		return
	}
	networkID := strings.TrimSpace(r.URL.Query().Get("network_id"))
	if networkID == "" {
		http.Error(rw, "network_id is required", http.StatusBadRequest)
		return
	}
	network, ok := w.loadAccessibleNetwork(rw, r, op, networkID)
	if !ok {
		return
	}
	filter := store.HostFilter{NetworkID: network.ID}
	if op.Role != "admin" {
		filter.CAIDs = []string{network.CAID}
	}
	w.serveAvailableIP(rw, r, network, filter)
}

func (w *Web) serveAvailableIP(rw http.ResponseWriter, r *http.Request, network *models.Network, filter store.HostFilter) {
	query := r.URL.Query()
	cidr := query.Get("cidr")
	if cidr == "" && len(network.CIDRs) == 1 {
		cidr = network.CIDRs[0]
	}
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil || !slices.Contains(network.CIDRs, cidr) {
		http.Error(rw, "Invalid network CIDR", http.StatusBadRequest)
		return
	}
	hosts, err := w.store.ListHosts(r.Context(), filter)
	if err != nil {
		http.Error(rw, "Failed to load addresses", http.StatusInternalServerError)
		return
	}
	ip := firstAvailableIP(prefix, hosts, query["exclude"])
	if !ip.IsValid() {
		rw.WriteHeader(http.StatusNoContent)
		return
	}
	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(ip)
}

func firstAvailableIP(prefix netip.Prefix, hosts []*models.Host, drafts []string) netip.Addr {
	used := make(map[netip.Addr]bool)
	markUsed := func(ips []string) {
		for _, raw := range ips {
			if ip, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
				used[ip] = true
			}
		}
	}
	for _, host := range hosts {
		markUsed(host.NebulaIPs)
	}
	markUsed(drafts)
	for ip := prefix.Masked().Addr(); prefix.Contains(ip); ip = ip.Next() {
		if used[ip] || (ip.Is4() && isIPv4Boundary(prefix, ip)) {
			continue
		}
		return ip
	}
	return netip.Addr{}
}
