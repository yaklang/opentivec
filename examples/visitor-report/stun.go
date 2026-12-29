package main

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	exitTTL  = time.Minute
	maxExits = 10000
)

// exits remembers the addresses that sent UDP packets to the STUN server within exitTTL. A visitor
// could otherwise report any address and learn from the page whether somebody came from there.
type exits struct {
	net.PacketConn

	mu   sync.Mutex
	seen map[netip.Addr]time.Time
}

func (e *exits) ReadFrom(p []byte) (int, net.Addr, error) {
	n, from, err := e.PacketConn.ReadFrom(p)
	if udp, ok := from.(*net.UDPAddr); ok && err == nil {
		e.add(udp.AddrPort().Addr().Unmap(), time.Now())
	}
	return n, from, err
}

func (e *exits) add(ip netip.Addr, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.seen == nil || len(e.seen) >= maxExits {
		e.seen = map[netip.Addr]time.Time{}
	}
	e.seen[ip] = now
}

func (e *exits) has(address string, now time.Time) bool {
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	at, ok := e.seen[ip.Unmap()]
	return ok && now.Sub(at) < exitTTL
}
