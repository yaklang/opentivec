package collect

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	stunHeaderBytes            = 20
	stunMagicCookie            = 0x2112A442
	stunBindingRequest         = 0x0001
	stunBindingSuccess         = 0x0101
	stunAllocateRequest        = 0x0003
	stunAllocateError          = 0x0113
	stunAttrUsername           = 0x0006
	stunAttrMessageIntegrity   = 0x0008
	stunAttrErrorCode          = 0x0009
	stunAttrRealm              = 0x0014
	stunAttrNonce              = 0x0015
	stunAttrRequestedTransport = 0x0019
	stunAttrXORMappedAddress   = 0x0020

	stunRealm          = "opentivec"
	stunChallengeTTL   = time.Minute
	stunNonceBucket    = 30 * time.Second
	maxSTUNChallenges  = 10000
	maxVerifiedAddrs   = 4
	stunIntegrityBytes = 20
)

// ServeSTUN answers STUN binding requests (RFC 8489) on pc until it is closed, then returns nil.
// Browsers learn their public UDP address from it, see middleware.Handler.STUNServer. It keeps no
// state, needs no authentication and ignores every other kind of packet. It covers what browsers send
// and is not a general STUN server: it does not interpret the attributes of a request.
// Any read error other than closing pc ends it, so log the result.
func ServeSTUN(pc net.PacketConn) error {
	return serveSTUN(pc, nil)
}

func serveSTUN(pc net.PacketConn, v *STUNVerifier) error {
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
		var resp []byte
		if v != nil {
			resp = v.handlePacket(buf[:n], udp.AddrPort())
		} else {
			resp = stunResponse(buf[:n], udp.AddrPort())
		}
		if resp != nil {
			_, _ = pc.WriteTo(resp, from)
		}
	}
}

// STUNVerifier binds a browser's public UDP address to a one-time challenge credential through a
// stateless TURN-style 401 challenge (RFC 5389 / RFC 8656) without allocating any relay ports.
//
// Serve answers both plain STUN binding requests and authenticated Allocate challenges on the same
// UDP socket. After verifying the round-trip nonce (bound to the UDP source address) and the
// challenge's MESSAGE-INTEGRITY credential, it records the observed UDP source IP under that
// one-time username and replies 403 Forbidden so no relay is ever created.
//
// Challenge state lives in process memory; multi-instance deployments must route a session's HTTP
// report and UDP STUN traffic to the same instance.
type STUNVerifier struct {
	secret []byte
	now    func() time.Time

	mu     sync.Mutex
	active map[string]*stunChallenge
	old    map[string]*stunChallenge
}

type stunChallenge struct {
	binding  string
	password string
	issuedAt time.Time
	addrs    []string
}

// NewSTUNVerifier creates a STUNVerifier keyed with secret. When secret is empty, a random key is
// generated for this process.
func NewSTUNVerifier(secret string) *STUNVerifier {
	var key []byte
	if secret != "" {
		sum := sha256.Sum256([]byte("opentivec:stun-verifier:" + secret))
		key = sum[:]
	} else {
		key = make([]byte, 32)
		_, _ = rand.Read(key)
	}
	return &STUNVerifier{
		secret: key,
		now:    time.Now,
	}
}

// Serve handles STUN binding requests and verified Allocate challenges on pc until pc is closed.
func (v *STUNVerifier) Serve(pc net.PacketConn) error {
	return serveSTUN(pc, v)
}

// Issue creates a short-lived one-time STUN/TURN credential tied to binding (for example a visit ID
// or signed device token ID). Returns empty strings when binding is empty.
func (v *STUNVerifier) Issue(binding string) (username, password string) {
	if v == nil || binding == "" {
		return "", ""
	}
	var raw [32]byte
	_, _ = rand.Read(raw[:])
	username = hex.EncodeToString(raw[:16])
	password = hex.EncodeToString(raw[16:])
	now := v.now()

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.active == nil || len(v.active) >= maxSTUNChallenges {
		v.active, v.old = map[string]*stunChallenge{}, v.active
	}
	v.active[username] = &stunChallenge{
		binding:  binding,
		password: password,
		issuedAt: now,
	}
	return username, password
}

// Consume returns the UDP source addresses verified for username, provided the challenge has not
// expired and belongs to binding. The challenge is deleted on consumption so it cannot be replayed.
func (v *STUNVerifier) Consume(username, binding string) []string {
	if v == nil || username == "" || binding == "" {
		return nil
	}
	now := v.now()
	v.mu.Lock()
	defer v.mu.Unlock()

	var ch *stunChallenge
	var inActive bool
	if c, ok := v.active[username]; ok {
		ch, inActive = c, true
	} else if c, ok := v.old[username]; ok {
		ch = c
	}
	if ch == nil {
		return nil
	}
	if now.Sub(ch.issuedAt) > stunChallengeTTL {
		if inActive {
			delete(v.active, username)
		} else {
			delete(v.old, username)
		}
		return nil
	}
	if ch.binding != binding {
		return nil
	}
	if inActive {
		delete(v.active, username)
	} else {
		delete(v.old, username)
	}
	return slices.Clone(ch.addrs)
}

func (v *STUNVerifier) handlePacket(req []byte, from netip.AddrPort) []byte {
	if len(req) < stunHeaderBytes || binary.BigEndian.Uint32(req[4:]) != stunMagicCookie ||
		int(binary.BigEndian.Uint16(req[2:])) != len(req)-stunHeaderBytes || len(req)%4 != 0 {
		return nil
	}
	switch binary.BigEndian.Uint16(req) {
	case stunBindingRequest:
		return stunResponse(req, from)
	case stunAllocateRequest:
		return v.handleAllocate(req, from)
	default:
		return nil
	}
}

func (v *STUNVerifier) handleAllocate(req []byte, from netip.AddrPort) []byte {
	tx := req[4:stunHeaderBytes]
	ip := from.Addr().Unmap()
	now := v.now()

	var user, realm, nonce, integrity []byte
	hasTransport := false
	miOffset := -1
	pos := stunHeaderBytes
	for pos+4 <= len(req) {
		typ := binary.BigEndian.Uint16(req[pos : pos+2])
		length := int(binary.BigEndian.Uint16(req[pos+2 : pos+4]))
		padded := (length + 3) &^ 3
		if pos+4+padded > len(req) {
			return nil
		}
		val := req[pos+4 : pos+4+length]
		switch typ {
		case stunAttrRequestedTransport:
			if length == 4 && val[0] == 17 { // RFC 8656 §7.2: UDP transport protocol number 17
				hasTransport = true
			}
		case stunAttrUsername:
			user = val
		case stunAttrRealm:
			realm = val
		case stunAttrNonce:
			nonce = val
		case stunAttrMessageIntegrity:
			miOffset = pos
			integrity = val
		}
		pos += 4 + padded
		if miOffset >= 0 {
			// RFC 5389 §15.4: attributes after MESSAGE-INTEGRITY (other than FINGERPRINT) are ignored.
			break
		}
	}

	if !hasTransport {
		// Drop malformed Allocate probes without RFC 8656 REQUESTED-TRANSPORT to curb UDP amplification.
		return nil
	}
	if len(user) == 0 || len(nonce) == 0 || miOffset < 0 || len(integrity) != stunIntegrityBytes {
		return stunErrorResponse(tx, 401, "", stunRealm, v.nonceFor(ip, now), nil)
	}
	if string(realm) != stunRealm {
		return stunErrorResponse(tx, 401, "", stunRealm, v.nonceFor(ip, now), nil)
	}
	ok, stale := v.checkNonce(string(nonce), ip, now)
	if stale {
		return stunErrorResponse(tx, 438, "", stunRealm, v.nonceFor(ip, now), nil)
	}
	if !ok {
		return stunErrorResponse(tx, 401, "", stunRealm, v.nonceFor(ip, now), nil)
	}

	password, found := v.lookupPassword(string(user), now)
	if !found {
		return stunErrorResponse(tx, 401, "", stunRealm, v.nonceFor(ip, now), nil)
	}
	key := md5.Sum([]byte(string(user) + ":" + stunRealm + ":" + password))
	if !verifyMessageIntegrity(req, miOffset, key[:], integrity) {
		return stunErrorResponse(tx, 401, "", stunRealm, v.nonceFor(ip, now), nil)
	}

	v.recordAddr(string(user), ip.String(), now)
	// Signed 403 ends ICE gathering promptly in both Chromium and Firefox without allocating any relay.
	return stunErrorResponse(tx, 403, "", "", "", key[:])
}

func (v *STUNVerifier) lookupPassword(username string, now time.Time) (string, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	ch := v.active[username]
	if ch == nil {
		ch = v.old[username]
	}
	if ch == nil || now.Sub(ch.issuedAt) > stunChallengeTTL {
		return "", false
	}
	return ch.password, true
}

func (v *STUNVerifier) recordAddr(username, addr string, now time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	ch := v.active[username]
	if ch == nil {
		ch = v.old[username]
	}
	if ch == nil || now.Sub(ch.issuedAt) > stunChallengeTTL {
		return
	}
	if len(ch.addrs) < maxVerifiedAddrs && !slices.Contains(ch.addrs, addr) {
		ch.addrs = append(ch.addrs, addr)
	}
}

func (v *STUNVerifier) nonceFor(ip netip.Addr, now time.Time) string {
	return v.nonceAt(ip, now.Unix()/int64(stunNonceBucket/time.Second))
}

func (v *STUNVerifier) nonceAt(ip netip.Addr, bucket int64) string {
	mac := hmac.New(sha256.New, v.secret)
	_, _ = fmt.Fprintf(mac, "stun-nonce:%s:%d", ip.Unmap().String(), bucket)
	return fmt.Sprintf("%x.%x", bucket, mac.Sum(nil)[:12])
}

func (v *STUNVerifier) checkNonce(nonce string, ip netip.Addr, now time.Time) (ok, stale bool) {
	bucketHex, _, hasDot := strings.Cut(nonce, ".")
	if !hasDot {
		return false, false
	}
	bucket, err := strconv.ParseInt(bucketHex, 16, 64)
	if err != nil {
		return false, false
	}
	expected := v.nonceAt(ip, bucket)
	if !hmac.Equal([]byte(nonce), []byte(expected)) {
		return false, false
	}
	cur := now.Unix() / int64(stunNonceBucket/time.Second)
	if bucket == cur || bucket == cur-1 {
		return true, false
	}
	return false, true
}

func verifyMessageIntegrity(req []byte, miOffset int, key, want []byte) bool {
	signed := make([]byte, miOffset)
	copy(signed, req[:miOffset])
	// RFC 5389 §15.4: Message Length during HMAC calculation covers up to and including MESSAGE-INTEGRITY.
	binary.BigEndian.PutUint16(signed[2:4], uint16(miOffset-stunHeaderBytes+4+stunIntegrityBytes))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(signed)
	return hmac.Equal(mac.Sum(nil), want)
}

func stunErrorResponse(tx []byte, code int, reason, realm, nonce string, integrityKey []byte) []byte {
	errVal := append([]byte{0, 0, byte(code / 100), byte(code % 100)}, reason...)
	attrs := appendSTUNAttr(nil, stunAttrErrorCode, errVal)
	if realm != "" {
		attrs = appendSTUNAttr(attrs, stunAttrRealm, []byte(realm))
	}
	if nonce != "" {
		attrs = appendSTUNAttr(attrs, stunAttrNonce, []byte(nonce))
	}
	msgLen := len(attrs)
	if len(integrityKey) > 0 {
		msgLen += 4 + stunIntegrityBytes
	}
	resp := binary.BigEndian.AppendUint16(nil, stunAllocateError)
	resp = binary.BigEndian.AppendUint16(resp, uint16(msgLen))
	resp = append(resp, tx...)
	resp = append(resp, attrs...)
	if len(integrityKey) > 0 {
		mac := hmac.New(sha1.New, integrityKey)
		_, _ = mac.Write(resp)
		resp = appendSTUNAttr(resp, stunAttrMessageIntegrity, mac.Sum(nil))
	}
	return resp
}

func appendSTUNAttr(buf []byte, typ uint16, val []byte) []byte {
	buf = binary.BigEndian.AppendUint16(buf, typ)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(val)))
	buf = append(buf, val...)
	for len(buf)%4 != 0 {
		buf = append(buf, 0)
	}
	return buf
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
	resp = binary.BigEndian.AppendUint16(resp, stunAttrXORMappedAddress)
	resp = binary.BigEndian.AppendUint16(resp, uint16(4+len(ip)))
	resp = append(resp, 0, family)
	resp = binary.BigEndian.AppendUint16(resp, from.Port()^(stunMagicCookie>>16))
	for i, b := range ip {
		resp = append(resp, b^req[4+i]) // cookie, then transaction ID
	}
	return resp
}
