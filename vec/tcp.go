package vec

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"slices"
	"strings"
)

// TCPMeta holds passive TCP/SYN stack fingerprint attributes injected by an L4/eBPF/proxy layer.
type TCPMeta struct {
	TTL         int
	WindowSize  int
	MSS         int
	WindowScale int
	DF          bool
	Options     []string
	JA4T        string
}

// hasData reports whether any field of TCPMeta is populated.
func (t TCPMeta) hasData() bool {
	return t.TTL > 0 || t.WindowSize > 0 || t.MSS > 0 || t.WindowScale > 0 || len(t.Options) > 0 || t.JA4T != ""
}

// InferTCPOS performs passive OS inference from TCP/SYN stack metadata.
// It returns normalized likelihood scores in [0,1] for Windows, Linux, and macOS/iOS,
// normalized hop distance from the estimated initial TTL, and the top OS guess
// ("windows", "linux", "macos", or "" when indeterminate).
func InferTCPOS(t TCPMeta) (win, linux, macOS, ttlDist float32, guess string) {
	if !t.hasData() {
		return 0, 0, 0, 0, ""
	}

	window := t.WindowSize
	var ja4tOpts string
	if t.JA4T != "" {
		w, opts := parseJA4TBasic(t.JA4T)
		if window == 0 {
			window = w
		}
		ja4tOpts = opts
	}

	// Estimate initial TTL and hop distance.
	var initTTL int
	if t.TTL > 0 {
		switch {
		case t.TTL <= 64:
			initTTL = 64
		case t.TTL <= 128:
			initTTL = 128
		default:
			initTTL = 255
		}
		hops := initTTL - t.TTL
		ttlDist = clamp01(float32(hops) / 32.0)
	}

	var wScore, lScore, mScore float32

	// 1. Initial TTL signal.
	switch initTTL {
	case 128:
		wScore += 0.55
	case 64:
		lScore += 0.30
		mScore += 0.30
	}

	// 2. TCP option sequence signal (Options slice or JA4T numeric option list).
	hasSack, hasTS, hasWS, darwinOrder, linuxOrder, winOrder := classifyTCPOptions(t.Options, ja4tOpts)
	if darwinOrder {
		mScore += 0.55
	}
	if linuxOrder {
		lScore += 0.50
	}
	if winOrder {
		wScore += 0.35
	}
	if hasSack && hasTS && hasWS && !darwinOrder {
		lScore += 0.25
	}
	if hasSack && hasWS && !hasTS {
		wScore += 0.20
	}

	// 3. Initial window size signal.
	switch window {
	case 65535:
		if initTTL == 64 || darwinOrder {
			mScore += 0.30
		} else {
			wScore += 0.20
			mScore += 0.15
		}
	case 64240, 8192, 65392, 65520:
		if initTTL == 128 || !hasTS {
			wScore += 0.25
		} else {
			lScore += 0.15
		}
	case 29200, 65160, 14600, 5840, 32120:
		lScore += 0.25
	}

	win = clamp01(wScore)
	linux = clamp01(lScore)
	macOS = clamp01(mScore)

	best := float32(0)
	if win > best {
		best = win
		guess = "windows"
	}
	if linux > best {
		best = linux
		guess = "linux"
	}
	if macOS > best {
		best = macOS
		guess = "macos"
	}
	if best < 0.25 {
		guess = ""
	}
	return win, linux, macOS, ttlDist, guess
}

// parseJA4TBasic extracts window size and raw options string from a JA4T string
// formatted as "<window>_<opt-list>_<mss>_<wscale>" without heap allocations.
func parseJA4TBasic(ja4t string) (window int, opts string) {
	ja4t = strings.TrimSpace(ja4t)
	u1 := strings.IndexByte(ja4t, '_')
	if u1 <= 0 {
		return 0, ""
	}
	window = parsePositiveInt(ja4t[:u1])
	rest := ja4t[u1+1:]
	if u2 := strings.IndexByte(rest, '_'); u2 >= 0 {
		opts = rest[:u2]
	} else {
		opts = rest
	}
	return window, opts
}

func parsePositiveInt(s string) int {
	if len(s) == 0 {
		return 0
	}
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func classifyTCPOptions(opts []string, ja4tOpts string) (hasSack, hasTS, hasWS, darwinOrder, linuxOrder, winOrder bool) {
	// Normalize into a small fixed stack buffer of canonical option codes:
	// 'M'=mss(2), 'N'=nop(1), 'W'=ws(3), 'S'=sack(4), 'T'=ts(8), 'E'=eol(0)
	var seq [16]byte
	n := 0

	if len(opts) > 0 {
		for _, o := range opts {
			if n >= len(seq) {
				break
			}
			var code byte
			switch {
			case equalFoldASCII(o, "mss"):
				code = 'M'
			case equalFoldASCII(o, "nop"):
				code = 'N'
			case equalFoldASCII(o, "ws") || equalFoldASCII(o, "wscale"):
				code = 'W'
				hasWS = true
			case equalFoldASCII(o, "sack") || equalFoldASCII(o, "sackok") || equalFoldASCII(o, "sack_perm"):
				code = 'S'
				hasSack = true
			case equalFoldASCII(o, "ts") || equalFoldASCII(o, "timestamps"):
				code = 'T'
				hasTS = true
			case equalFoldASCII(o, "eol"):
				code = 'E'
			}
			if code != 0 {
				seq[n] = code
				n++
			}
		}
	} else if ja4tOpts != "" {
		// Parse dash-separated TCP option kind numbers (e.g. "2-1-3-1-1-8-4-0").
		start := 0
		for i := 0; i <= len(ja4tOpts) && n < len(seq); i++ {
			if i == len(ja4tOpts) || ja4tOpts[i] == '-' {
				tok := ja4tOpts[start:i]
				start = i + 1
				var code byte
				switch tok {
				case "2":
					code = 'M'
				case "1":
					code = 'N'
				case "3":
					code = 'W'
					hasWS = true
				case "4":
					code = 'S'
					hasSack = true
				case "8":
					code = 'T'
					hasTS = true
				case "0":
					code = 'E'
				}
				if code != 0 {
					seq[n] = code
					n++
				}
			}
		}
	}

	if n == 0 {
		return
	}
	pat := string(seq[:n])
	// Darwin/macOS/iOS signature: mss,nop,ws,nop,nop,ts,sack[,eol]
	if strings.HasPrefix(pat, "MNWNNTS") {
		darwinOrder = true
	}
	// Linux signature: mss,sack,ts,nop,ws
	if strings.HasPrefix(pat, "MSTNW") {
		linuxOrder = true
	}
	// Windows signature: mss,nop,ws,nop,nop,sack (no ts)
	if strings.HasPrefix(pat, "MNWNNS") && !hasTS {
		winOrder = true
	}
	return
}

// ComputeJA4H computes a compact JA4H-style HTTP header fingerprint:
//
//	<method2><ver2><cookie><referer><hdrCount2><lang4>_<sortedHdrHash12>
//
// Returns "" if r is nil.
func ComputeJA4H(r *http.Request) string {
	if r == nil {
		return ""
	}

	// 1. Method (2 lowercase chars).
	method := strings.ToLower(strings.TrimSpace(r.Method))
	var m2 [2]byte
	switch len(method) {
	case 0:
		m2 = [2]byte{'g', 'e'}
	case 1:
		m2 = [2]byte{method[0], 'x'}
	default:
		m2 = [2]byte{method[0], method[1]}
	}

	// 2. HTTP protocol version (2 digits).
	ver := "11"
	switch {
	case r.ProtoMajor >= 3:
		ver = "30"
	case r.ProtoMajor == 2:
		ver = "20"
	case r.ProtoMajor == 1 && r.ProtoMinor == 0:
		ver = "10"
	}

	// 3. Cookie & Referer flags.
	cookieFlag := byte('n')
	if r.Header.Get("Cookie") != "" {
		cookieFlag = 'c'
	}
	refererFlag := byte('n')
	if r.Header.Get("Referer") != "" {
		refererFlag = 'r'
	}

	// 4. Collect sorted lowercase header names (excluding cookie and referer per JA4H).
	names := make([]string, 0, len(r.Header))
	for k := range r.Header {
		kl := strings.ToLower(k)
		if kl == "cookie" || kl == "referer" {
			continue
		}
		names = append(names, kl)
	}
	slices.Sort(names)

	hdrCount := len(names)
	if hdrCount > 99 {
		hdrCount = 99
	}
	cHi := byte('0' + hdrCount/10)
	cLo := byte('0' + hdrCount%10)

	// 5. Primary Accept-Language (4 lowercase alphanumeric chars, right-padded with '0').
	lang4 := [4]byte{'0', '0', '0', '0'}
	if al := r.Header.Get("Accept-Language"); al != "" {
		n := 0
		for i := 0; i < len(al) && n < 4; i++ {
			c := al[i]
			if c == ',' || c == ';' {
				break
			}
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
				lang4[n] = c
				n++
			}
		}
	}

	// 6. SHA-256 of sorted header names joined by ',', truncated to 12 hex chars.
	h := sha256.New()
	for i, name := range names {
		if i > 0 {
			_, _ = h.Write([]byte{','})
		}
		_, _ = h.Write([]byte(name))
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	var hexBuf [12]byte
	hex.Encode(hexBuf[:], sum[:6])

	var out [25]byte
	out[0] = m2[0]
	out[1] = m2[1]
	out[2] = ver[0]
	out[3] = ver[1]
	out[4] = cookieFlag
	out[5] = refererFlag
	out[6] = cHi
	out[7] = cLo
	copy(out[8:12], lang4[:])
	out[12] = '_'
	copy(out[13:25], hexBuf[:])
	return string(out[:])
}
