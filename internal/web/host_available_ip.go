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

// Suggestions do not reserve addresses. The edit handler rechecks them on save.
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
