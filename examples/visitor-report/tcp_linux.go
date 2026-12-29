package main

import (
	"context"
	"net"
	"syscall"
	"time"
	"unsafe"

	"github.com/yaklang/opentivec/collect"
	"golang.org/x/sys/unix"
)

// listen opens a TCP listener whose kernel keeps each connection's SYN packet. It needs no privileges.
func listen(addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var optErr error
		err := c.Control(func(fd uintptr) {
			optErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_SAVE_SYN, 1)
		})
		if err != nil {
			return err
		}
		return optErr
	}}
	return lc.Listen(context.Background(), "tcp", addr)
}

func savedSYN(c *net.TCPConn) *collect.TCPMeta {
	var meta *collect.TCPMeta
	withFD(c, func(fd uintptr) {
		buf := make([]byte, 512)
		size := uint32(len(buf))
		_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.IPPROTO_TCP, unix.TCP_SAVED_SYN,
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
		if errno == 0 {
			meta = parseSYN(buf[:size])
		}
	})
	return meta
}

func tcpRTT(c *net.TCPConn) time.Duration {
	var rtt time.Duration
	withFD(c, func(fd uintptr) {
		if info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			rtt = time.Duration(info.Min_rtt) * time.Microsecond
		}
	})
	return rtt
}

func withFD(c *net.TCPConn, fn func(fd uintptr)) {
	if c == nil {
		return
	}
	if raw, err := c.SyscallConn(); err == nil {
		_ = raw.Control(fn)
	}
}
