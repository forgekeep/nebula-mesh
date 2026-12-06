package cli

import (
	"container/list"
	"crypto/tls"
	"net"
	"net/http"
	"sync"
)

func limitIdleConnections(maxIdle int) func(net.Conn, http.ConnState) {
	var mu sync.Mutex
	var oldestFirst list.List
	idle := make(map[net.Conn]*list.Element)
	return func(conn net.Conn, state http.ConnState) {
		mu.Lock()
		defer mu.Unlock()
		if previous := idle[conn]; previous != nil {
			oldestFirst.Remove(previous)
			delete(idle, conn)
		}
		if state != http.StateIdle {
			return
		}
		idle[conn] = oldestFirst.PushBack(conn)
		if oldestFirst.Len() <= maxIdle {
			return
		}
		evicted := oldestFirst.Remove(oldestFirst.Front()).(net.Conn)
		delete(idle, evicted)
		// Free the socket immediately without waiting for a TLS close alert to write.
		if tlsConn, ok := evicted.(*tls.Conn); ok {
			evicted = tlsConn.NetConn()
		}
		_ = evicted.Close()
	}
}
