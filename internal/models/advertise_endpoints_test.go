package models

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHost_AdvertiseEndpoints(t *testing.T) {
	tests := []struct {
		name string
		host *Host
		want []string
	}{
		{"relay", &Host{IsRelay: true, PublicIP: "203.0.113.50", ListenPort: 4242}, []string{"203.0.113.50:4242"}},
		{"IPv6 relay", &Host{IsRelay: true, PublicIP: "2001:db8::50", ListenPort: 4242}, []string{"[2001:db8::50]:4242"}},
		{"relay without public_ip", &Host{IsRelay: true, ListenPort: 4242}, nil},
		{"relay without listen_port", &Host{IsRelay: true, PublicIP: "203.0.113.50"}, nil},
		{"lighthouse and relay", &Host{IsLighthouse: true, IsRelay: true, PublicIP: "203.0.113.50", ListenPort: 4242}, nil},
		{"plain host", &Host{PublicIP: "203.0.113.50", ListenPort: 4242}, nil},
		{"nil host", nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.host.AdvertiseEndpoints())
		})
	}
}
