//go:build !linux

package main

import (
	"net"
	"time"

	"github.com/yaklang/opentivec/collect"
)

func listen(addr string) (net.Listener, error) { return net.Listen("tcp", addr) }

func savedSYN(*net.TCPConn) *collect.TCPMeta { return nil }

func tcpRTT(*net.TCPConn) time.Duration { return 0 }
