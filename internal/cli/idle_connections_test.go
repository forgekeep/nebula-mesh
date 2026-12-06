package cli

import (
	"crypto/tls"
	"net"
	"net/http"
	"testing"
)

// SEC-AVAIL-001: the listener reclaims idle slots without closing active connections.
func TestManagementIdleConnectionBudget(t *testing.T) {
	state := limitIdleConnections(1)
	makeConn := func() *trackedIdleConn {
		local, peer := net.Pipe()
		t.Cleanup(func() { _ = local.Close(); _ = peer.Close() })
		return &trackedIdleConn{Conn: local}
	}
	a, b, c, d := makeConn(), makeConn(), makeConn(), makeConn()
	state(a, http.StateIdle)
	if a.closed {
		t.Fatal("connection within the idle budget was closed")
	}
	state(b, http.StateIdle)
	if !a.closed || b.closed {
		t.Fatal("the oldest idle connection was not replaced by the newest")
	}
	state(b, http.StateActive)
	state(c, http.StateIdle)
	if b.closed || c.closed {
		t.Fatal("an active connection occupied an idle slot")
	}
	state(c, http.StateHijacked)
	state(d, http.StateIdle)
	if c.closed || d.closed {
		t.Fatal("a hijacked connection occupied an idle slot")
	}
	state(d, http.StateClosed)
	state(b, http.StateIdle)
	if b.closed || d.closed {
		t.Fatal("a closed connection occupied an idle slot")
	}
	tlsSocket := makeConn()
	state(tls.Server(tlsSocket, &tls.Config{MinVersion: tls.VersionTLS12}), http.StateIdle)
	state(d, http.StateIdle)
	if !tlsSocket.closed {
		t.Fatal("evicted TLS connection retained its underlying socket")
	}
}

type trackedIdleConn struct {
	net.Conn
	closed bool
}

func (c *trackedIdleConn) Close() error {
	c.closed = true
	return c.Conn.Close()
}
