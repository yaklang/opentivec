package collect

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
)

const (
	stunHeaderBytes      = 20
	stunMagicCookie      = 0x2112A442
	stunBindingRequest   = 0x0001
	stunBindingSuccess   = 0x0101
	stunXORMappedAddress = 0x0020
)

// ServeSTUN answers STUN binding requests (RFC 8489) on pc until it is closed, then returns nil.
// Browsers learn their public UDP address from it, see middleware.Handler.STUNServer. It keeps no
// state, needs no authentication and ignores every other kind of packet. It covers what browsers send
// and is not a general STUN server: it does not interpret the attributes of a request.
// Any read error other than closing pc ends it, so log the result.
func ServeSTUN(pc net.PacketConn) error {
	// Windows fails a read when the datagram does not fit, and anyone can send a large one.
	buf := make([]byte, 1<<16)
	for {
		n, from, err := pc.ReadFrom(buf)
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			return err
		}
		udp, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		if resp := stunResponse(buf[:n], udp.AddrPort()); resp != nil {
			_, _ = pc.WriteTo(resp, from)
		}
	}
}

// stunResponse returns nil unless req is a binding request.
func stunResponse(req []byte, from netip.AddrPort) []byte {
	if len(req) < stunHeaderBytes || binary.BigEndian.Uint16(req) != stunBindingRequest ||
		binary.BigEndian.Uint32(req[4:]) != stunMagicCookie || int(binary.BigEndian.Uint16(req[2:])) != len(req)-stunHeaderBytes || len(req)%4 != 0 {
		return nil
	}
	ip := from.Addr().Unmap().AsSlice()
	family := byte(1)
	if len(ip) == 16 {
		family = 2
	}
	resp := binary.BigEndian.AppendUint16(nil, stunBindingSuccess)
	resp = binary.BigEndian.AppendUint16(resp, uint16(8+len(ip)))
	resp = append(resp, req[4:stunHeaderBytes]...)
	resp = binary.BigEndian.AppendUint16(resp, stunXORMappedAddress)
	resp = binary.BigEndian.AppendUint16(resp, uint16(4+len(ip)))
	resp = append(resp, 0, family)
	resp = binary.BigEndian.AppendUint16(resp, from.Port()^(stunMagicCookie>>16))
	for i, b := range ip {
		resp = append(resp, b^req[4+i]) // cookie, then transaction ID
	}
	return resp
}
