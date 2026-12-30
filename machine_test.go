package opentivec_test

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/store/memory"
)

// Two browsers on one laptop share only what does not depend on the browser.
var (
	laptopChrome = fingerprint.Features{
		"pf": "mac", "tz": "zone", "to": "offsets", "it": "intl", "sc": "1680x1050", "sa": "1680x932", "pr": "2", "tp": "0", "pt": "fine", "gx": "precision", "hc": "8",
		"gl": "gl-c", "gp": "gp-c", "ft": "ft-c", "mp": "mp-c", "mc": "mc-c", "cv": "cv-c", "au": "au-c", "vo": "vo-c", "sr": "google", "cd": "30", "lg": "lg-c", "sq": "sq-c", "dm": "dm", "sv": "sv",
	}
	laptopSafari = with(laptopChrome, fingerprint.Features{
		"gl": "gl-s", "gp": "gp-s", "ft": "ft-s", "mp": "mp-s", "mc": "mc-s", "cv": "cv-s", "au": "au-s", "vo": "vo-s", "sr": "apple", "cd": "24", "lg": "lg-s", "sq": "sq-s", "dm": "", "sv": "", "wg": "wg",
	})
)

func with(base, changes fingerprint.Features) fingerprint.Features {
	out := maps.Clone(base)
	maps.Copy(out, changes)
	return out
}

func TestLinkMachine(t *testing.T) {
	const exit = "203.0.113.10"
	otherMac := fingerprint.Features{"gl": "gl-x", "gp": "gp-x", "gx": "gx-x", "ft": "ft-x", "mp": "mp-x", "mc": "mc-x", "hc": "10"}
	type visitor struct {
		address  string
		features fingerprint.Features
	}
	for _, tt := range []struct {
		name    string
		earlier []visitor
		now     visitor
		want    int // 1-based index of the linked earlier visitor, 0 for none
	}{
		{"other browser", []visitor{{exit, laptopChrome}}, visitor{exit, laptopSafari}, 1},
		{"other browser after the Dock grew", []visitor{{exit, with(laptopChrome, fingerprint.Features{"sa": "1680x929"})}}, visitor{exit, laptopSafari}, 1},
		{"Firefox rounds touch points", []visitor{{exit, with(laptopChrome, fingerprint.Features{"tp": "10"})}}, visitor{exit, with(laptopSafari, fingerprint.Features{"tp": "5"})}, 1},
		{"nobody else", nil, visitor{exit, laptopSafari}, 0},
		{"other address of one egress pool", []visitor{{"203.0.113.11", laptopChrome}}, visitor{exit, laptopSafari}, 0},
		{"temporary IPv6 addresses", []visitor{{"2001:db8:1:2::a", laptopChrome}}, visitor{"2001:db8:1:2::b", laptopSafari}, 1},
		{"other IPv6 network", []visitor{{"2001:db8:1:3::a", laptopChrome}}, visitor{"2001:db8:1:2::b", laptopSafari}, 0},
		{"other screen", []visitor{{exit, with(laptopChrome, fingerprint.Features{"sc": "1920x1080"})}}, visitor{exit, laptopSafari}, 0},
		{"unreadable screen", []visitor{{exit, with(laptopChrome, fingerprint.Features{"sc": ""})}}, visitor{exit, with(laptopSafari, fingerprint.Features{"sc": ""})}, 0},
		{"same browser on another machine", []visitor{{exit, with(laptopChrome, otherMac)}}, visitor{exit, laptopChrome}, 0},
		{"same browser without its cookies", []visitor{{exit, laptopChrome}}, visitor{exit, laptopChrome}, 1},
		{"unrelated neighbour", []visitor{{exit, laptopChrome}, {exit, with(laptopChrome, fingerprint.Features{"sc": "1920x1080"})}}, visitor{exit, laptopSafari}, 1},
		{"two machines fit", []visitor{{exit, laptopChrome}, {exit, with(laptopChrome, otherMac)}}, visitor{exit, laptopSafari}, 0},
		{"shared egress", []visitor{{"192.0.2.10", laptopChrome}}, visitor{"192.0.2.10", laptopSafari}, 0},
		{"carrier-grade NAT", []visitor{{"100.64.0.2", laptopChrome}}, visitor{"100.64.0.2", laptopSafari}, 0},
		{"private network", []visitor{{"192.168.1.5", laptopChrome}}, visitor{"192.168.1.5", laptopSafari}, 0},
		{"not an address", []visitor{{"x", laptopChrome}}, visitor{"x", laptopSafari}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var signals []opentivec.Signal
			now := time.Now()
			eng, err := opentivec.NewEngine(opentivec.Config{
				Secret: "secret", Store: memory.New(), SharedCIDRs: []string{"192.0.2.0/24"},
				ClientIPResolver: func(*http.Request) string { return "198.51.100.7" }, // the web exit does not matter
				Now:              func() time.Time { return now },
				SignalHandler:    func(_ context.Context, _ *http.Request, s opentivec.Signal) { signals = append(signals, s) },
			})
			if err != nil {
				t.Fatal(err)
			}
			link := func(id string, v visitor) string {
				r := httptest.NewRequest(http.MethodPost, "https://example.com/", nil)
				r.AddCookie(&http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: opentivec.SealDeviceToken("secret", "example.com", id, now.Add(opentivec.DefaultDeviceLifetime))})
				got, err := eng.LinkMachine(t.Context(), r, v.address, v.features)
				if err != nil {
					t.Fatal(err)
				}
				return got
			}
			ids := []string{""}
			for _, v := range tt.earlier {
				ids = append(ids, opentivec.NewDeviceID())
				link(ids[len(ids)-1], v)
				now = now.Add(time.Minute)
			}
			signals = nil
			self := opentivec.NewDeviceID()
			for range 2 { // the visitor's own record must not get in the way
				if got := link(self, tt.now); got != ids[tt.want] {
					t.Fatalf("linked %q, want %q", got, ids[tt.want])
				}
			}
			if tt.want == 0 {
				if len(signals) != 0 {
					t.Fatalf("signals %+v", signals)
				}
				return
			}
			if len(signals) != 2 || signals[0].Name != opentivec.SignalPossibleSameMachine || signals[0].DeviceID != self || signals[0].Detail["device_id"] != ids[tt.want] {
				t.Fatalf("signals %+v", signals)
			}
			for range opentivec.MaxMachineSightings - 1 - len(tt.earlier) {
				link(opentivec.NewDeviceID(), visitor{tt.now.address, fingerprint.Features{"sc": "other"}})
			}
			if got := link(self, tt.now); got != "" {
				t.Errorf("linked %q on a crowded address", got)
			}
			now = now.Add(8 * 24 * time.Hour)
			if got := link(self, tt.now); got != "" {
				t.Errorf("linked %q after the retention", got)
			}
		})
	}
}

func TestLinkMachineNeedsDeviceCookie(t *testing.T) {
	eng, err := opentivec.NewEngine(opentivec.Config{Secret: "secret", Store: memory.New()})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "https://example.com/", nil)
	if got, err := eng.LinkMachine(t.Context(), r, "203.0.113.10", laptopChrome); got != "" || err != nil {
		t.Errorf("got %q, %v", got, err)
	}
}

// A late report with an old snapshot must not count as a fingerprint change.
func TestLinkMachineLeavesDecisionsAlone(t *testing.T) {
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "secret", Store: memory.New(), ChurnLimit: 1, RiskScorer: infer.NewDefaultRiskScorer(),
		ClientIPResolver: func(*http.Request) string { return "198.51.100.7" },
	})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "https://example.com/", nil)
	id := opentivec.NewDeviceID()
	r.AddCookie(&http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: opentivec.SealDeviceToken("secret", "example.com", id, time.Now().Add(opentivec.DefaultDeviceLifetime))})
	if _, err := eng.RecordFingerprint(t.Context(), r, id, laptopChrome); err != nil {
		t.Fatal(err)
	}
	decide := func() opentivec.Decision {
		d, err := eng.Evaluate(httptest.NewRecorder(), r)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	before := decide()
	if _, err := eng.LinkMachine(t.Context(), r, "203.0.113.10", laptopSafari); err != nil {
		t.Fatal(err)
	}
	after := decide()
	if !slices.Equal(before.Signals, after.Signals) || before.RiskScore != after.RiskScore || before.Trust.VetoReason != after.Trust.VetoReason {
		t.Errorf("before %+v\nafter %+v", before, after)
	}
	if churn, err := eng.RecordFingerprint(t.Context(), r, id, laptopChrome); churn != 0 || err != nil {
		t.Errorf("churn %d, err %v", churn, err)
	}
}

func TestLinkMachinesReturnsAllMutualPeers(t *testing.T) {
	eng, err := opentivec.NewEngine(opentivec.Config{Secret: "secret", Store: memory.New()})
	if err != nil {
		t.Fatal(err)
	}
	reqWith := func(id string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "https://example.com/", nil)
		r.AddCookie(&http.Cookie{
			Name:  opentivec.DefaultDeviceCookieName,
			Value: opentivec.SealDeviceToken("secret", "example.com", id, time.Now().Add(opentivec.DefaultDeviceLifetime)),
		})
		return r
	}
	id1, id2, id3 := opentivec.NewDeviceID(), opentivec.NewDeviceID(), opentivec.NewDeviceID()
	if got, err := eng.LinkMachines(t.Context(), reqWith(id1), "203.0.113.10", laptopChrome); err != nil || len(got) != 0 {
		t.Fatalf("first: got=%v err=%v", got, err)
	}
	if got, err := eng.LinkMachines(t.Context(), reqWith(id2), "203.0.113.10", laptopSafari); err != nil || !slices.Equal(got, []string{id1}) {
		t.Fatalf("second: got=%v err=%v", got, err)
	}
	// Third browser (or cleared cookies) on the same machine links back to both earlier identities.
	laptopFirefox := with(laptopChrome, fingerprint.Features{"sr": "firefox", "gl": "gl-f", "cv": "cv-f"})
	got, err := eng.LinkMachines(t.Context(), reqWith(id3), "203.0.113.10", laptopFirefox)
	if err != nil || len(got) != 2 || !slices.Contains(got, id1) || !slices.Contains(got, id2) {
		t.Fatalf("third: got=%v want both %s and %s, err=%v", got, id1, id2, err)
	}
}

func TestLinkMachinesSameEngineDifferentShellsAndNATIsolation(t *testing.T) {
	const exit = "203.0.113.20"
	reqWith := func(id string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "https://example.com/", nil)
		r.AddCookie(&http.Cookie{
			Name:  opentivec.DefaultDeviceCookieName,
			Value: opentivec.SealDeviceToken("secret", "example.com", id, time.Now().Add(opentivec.DefaultDeviceLifetime)),
		})
		return r
	}

	// Real-world Windows PC: Chrome 159 (dm=32, V8 159 mp, 26 features) + WeChat XWeb Chr144
	// (dm=8, V8 144 mp, au/vo/lg/sq differ, 25 features with cached wg -> 39/51 = 76.47% and
	// 2 stable mismatches -> Same=false) + Firefox 162 (different sr).
	pcAChrome := with(laptopChrome, fingerprint.Features{"pf": "win32", "dm": "dm32", "wg": "wg-a", "sv": "sv-a"})
	pcAWeChat := with(pcAChrome, fingerprint.Features{
		"dm": "dm8", "mp": "mp-chr144", "au": "au-w", "vo": "vo-ms", "lg": "zh", "sq": "sq-w", "sv": "",
	})
	pcAEdge := with(pcAChrome, fingerprint.Features{
		"au": "au-e", "vo": "vo-edge", "lg": "zh", "sq": "sq-e", "mc": "mc-e",
	})
	pcAFirefox := with(pcAChrome, fingerprint.Features{
		"sr": "firefox", "gl": "gl-ff", "gp": "gp-ff", "mc": "mc-ff", "cv": "cv-ff", "au": "au-ff", "vo": "vo-ff", "dm": "", "sv": "",
	})
	// Different Windows PC on the same NAT with the same screen/tz/pr, different GPU/CPU/RAM/fonts/render.
	pcBChrome := with(pcAChrome, fingerprint.Features{
		"gl": "gl-b", "gp": "gp-b", "hc": "hc-b", "dm": "dm-b", "ft": "ft-b", "cv": "cv-b", "au": "au-b", "vo": "vo-b", "sv": "sv-b", "wg": "wg-b",
	})
	pcBEdge := with(pcBChrome, fingerprint.Features{
		"au": "au-be", "vo": "vo-be", "lg": "zh", "sq": "sq-be", "mc": "mc-be",
	})
	if fingerprint.Same(pcAChrome, pcAWeChat) {
		t.Fatal("precondition: Chrome vs first-visit WeChat should be below SameThreshold")
	}

	// 1. All 3 browsers on PC-A must link symmetrically in every visit order.
	for _, order := range []string{"WCF", "CFW", "FWC"} {
		t.Run("order_"+order, func(t *testing.T) {
			eng, err := opentivec.NewEngine(opentivec.Config{Secret: "secret", Store: memory.New()})
			if err != nil {
				t.Fatal(err)
			}
			feats := map[byte]fingerprint.Features{'C': pcAChrome, 'W': pcAWeChat, 'F': pcAFirefox}
			ids := map[byte]string{'C': opentivec.NewDeviceID(), 'W': opentivec.NewDeviceID(), 'F': opentivec.NewDeviceID()}
			for i := 0; i < 3; i++ {
				b := order[i]
				got, err := eng.LinkMachines(t.Context(), reqWith(ids[b]), exit, feats[b])
				if err != nil {
					t.Fatal(err)
				}
				if len(got) != i {
					t.Fatalf("step %d (%c): got %v (len %d), want %d peers", i, b, got, len(got), i)
				}
			}
			// Re-check first browser now sees both peers symmetrically.
			first := order[0]
			got, err := eng.LinkMachines(t.Context(), reqWith(ids[first]), exit, feats[first])
			if err != nil || len(got) != 2 {
				t.Fatalf("recheck %c: got %v, want 2 peers, err=%v", first, got, err)
			}
		})
	}

	// 2. Regression guard (High-1): PC-A Chrome vs PC-B Edge on the same NAT must NOT link.
	eng1, err := opentivec.NewEngine(opentivec.Config{Secret: "secret", Store: memory.New()})
	if err != nil {
		t.Fatal(err)
	}
	idA1, idB1 := opentivec.NewDeviceID(), opentivec.NewDeviceID()
	_, _ = eng1.LinkMachines(t.Context(), reqWith(idA1), exit, pcAChrome)
	if got, err := eng1.LinkMachines(t.Context(), reqWith(idB1), exit, pcBEdge); err != nil || len(got) != 0 {
		t.Fatalf("PC-A Chrome vs PC-B Edge linked unexpectedly: got=%v err=%v", got, err)
	}

	// 3. Regression guard (High-2): PC-A Chrome + PC-B Chrome, then PC-A Edge must link ONLY to PC-A Chrome.
	eng2, err := opentivec.NewEngine(opentivec.Config{Secret: "secret", Store: memory.New()})
	if err != nil {
		t.Fatal(err)
	}
	idA2, idB2, idAEdge := opentivec.NewDeviceID(), opentivec.NewDeviceID(), opentivec.NewDeviceID()
	_, _ = eng2.LinkMachines(t.Context(), reqWith(idA2), exit, pcAChrome)
	_, _ = eng2.LinkMachines(t.Context(), reqWith(idB2), exit, pcBChrome)
	if got, err := eng2.LinkMachines(t.Context(), reqWith(idAEdge), exit, pcAEdge); err != nil || !slices.Equal(got, []string{idA2}) {
		t.Fatalf("PC-A Edge after PC-A+PC-B Chrome: got=%v want [%s], err=%v", got, idA2, err)
	}

	// 4. "two machines fit" still blocks Firefox when both PC-A and PC-B Chrome share the exit.
	idFF := opentivec.NewDeviceID()
	if got, err := eng2.LinkMachines(t.Context(), reqWith(idFF), exit, pcAFirefox); err != nil || len(got) != 0 {
		t.Fatalf("Firefox with PC-A+PC-B Chrome linked unexpectedly: got=%v err=%v", got, err)
	}

	// 5. Custom FingerprintProfile must never be bypassed by SameMachineBuild.
	strictProf := fingerprint.DefaultBrowserProfile()
	strictProf.SameThreshold = 0.99
	engStrict, err := opentivec.NewEngine(opentivec.Config{Secret: "secret", Store: memory.New(), FingerprintProfile: strictProf})
	if err != nil {
		t.Fatal(err)
	}
	idS1, idS2 := opentivec.NewDeviceID(), opentivec.NewDeviceID()
	_, _ = engStrict.LinkMachines(t.Context(), reqWith(idS1), exit, pcAChrome)
	if got, err := engStrict.LinkMachines(t.Context(), reqWith(idS2), exit, pcAWeChat); err != nil || len(got) != 0 {
		t.Fatalf("custom profile bypassed by SameMachineBuild: got=%v err=%v", got, err)
	}
}

func TestLinkMachineToleratesSoftSettingChangesOnSameEngine(t *testing.T) {
	const exit = "203.0.113.10"
	eng, err := opentivec.NewEngine(opentivec.Config{Secret: "secret", Store: memory.New()})
	if err != nil {
		t.Fatal(err)
	}
	reqWith := func(id string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "https://example.com/", nil)
		r.AddCookie(&http.Cookie{
			Name:  opentivec.DefaultDeviceCookieName,
			Value: opentivec.SealDeviceToken("secret", "example.com", id, time.Now().Add(opentivec.DefaultDeviceLifetime)),
		})
		return r
	}

	id1 := opentivec.NewDeviceID()
	if got, err := eng.LinkMachine(t.Context(), reqWith(id1), exit, laptopChrome); err != nil || got != "" {
		t.Fatalf("baseline: got=%q err=%v", got, err)
	}

	// Same Chrome engine changes timezone, offsets, Intl, language, screen, avail area, scale, and storage quota.
	spoofedSoft := with(laptopChrome, fingerprint.Features{
		"tz": "America/New_York", "to": "ny-off", "it": "en-US-intl", "vo": "en-voices",
		"sc": "1280x720", "sa": "1280x680", "pr": "1", "lg": "en-US", "sq": "incognito-q",
	})
	if fingerprint.Same(laptopChrome, spoofedSoft) {
		t.Fatal("precondition: soft drift should drop below SameThreshold")
	}
	id2 := opentivec.NewDeviceID()
	if got, err := eng.LinkMachine(t.Context(), reqWith(id2), exit, spoofedSoft); err != nil || got != id1 {
		t.Fatalf("same-engine soft-setting drift not linked: got=%q want=%q err=%v", got, id1, err)
	}

	// Same engine with a single hardware contradiction (different GPU) and different screen must NOT link to id1 or id2.
	otherGPU := with(spoofedSoft, fingerprint.Features{"gl": "gl-other", "sc": "1366x768"})
	id3 := opentivec.NewDeviceID()
	if got, err := eng.LinkMachine(t.Context(), reqWith(id3), exit, otherGPU); err != nil || got != "" {
		t.Fatalf("different GPU with different screen linked unexpectedly: got=%q err=%v", got, err)
	}
}

// Regression tests for PR #59 review findings:
//   - Custom FingerprintProfile (extra probes or tighter thresholds) must never be bypassed by SameHardware.
//   - Three-way mixed sightings (external-screen Chrome + internal-screen Safari + internal-screen Chrome)
//     must keep the standard Safari match rather than clearing the whole result.
func TestLinkMachineRespectsCustomProfileAndThreeWayMix(t *testing.T) {
	const exit = "203.0.113.10"
	reqWith := func(id string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "https://example.com/", nil)
		r.AddCookie(&http.Cookie{
			Name:  opentivec.DefaultDeviceCookieName,
			Value: opentivec.SealDeviceToken("secret", "example.com", id, time.Now().Add(opentivec.DefaultDeviceLifetime)),
		})
		return r
	}

	// Case D: custom __otv_probes with weight 3 contradicting must veto linking.
	customProf := fingerprint.DefaultBrowserProfile().WithFeatures(map[string]int{"sn": 3, "im": 3})
	engD, err := opentivec.NewEngine(opentivec.Config{Secret: "secret", Store: memory.New(), FingerprintProfile: customProf})
	if err != nil {
		t.Fatal(err)
	}
	idD1, idD2 := opentivec.NewDeviceID(), opentivec.NewDeviceID()
	fD1 := with(laptopChrome, fingerprint.Features{"sn": "aaa", "im": "bbb"})
	fD2 := with(laptopChrome, fingerprint.Features{"sn": "xxx", "im": "yyy"})
	_, _ = engD.LinkMachine(t.Context(), reqWith(idD1), exit, fD1)
	if got, err := engD.LinkMachine(t.Context(), reqWith(idD2), exit, fD2); err != nil || got != "" {
		t.Fatalf("custom probe veto bypassed: got=%q err=%v", got, err)
	}

	// Case E: tighter SameThreshold=0.99 must not be bypassed by SameHardware.
	strictProf := fingerprint.DefaultBrowserProfile()
	strictProf.SameThreshold = 0.99
	engE, err := opentivec.NewEngine(opentivec.Config{Secret: "secret", Store: memory.New(), FingerprintProfile: strictProf})
	if err != nil {
		t.Fatal(err)
	}
	idE1, idE2 := opentivec.NewDeviceID(), opentivec.NewDeviceID()
	_, _ = engE.LinkMachine(t.Context(), reqWith(idE1), exit, laptopChrome)
	if got, err := engE.LinkMachine(t.Context(), reqWith(idE2), exit, with(laptopChrome, fingerprint.Features{"vo": "diff", "sq": "diff", "sa": "diff"})); err != nil || got != "" {
		t.Fatalf("custom threshold 0.99 bypassed: got=%q err=%v", got, err)
	}

	// Cases A & B: Chrome (external screen) -> Safari (internal screen) -> Chrome (internal screen).
	// Must keep Safari (not drop everything due to Chrome-ext vs Safari-int mismatch).
	engMix, err := opentivec.NewEngine(opentivec.Config{Secret: "secret", Store: memory.New()})
	if err != nil {
		t.Fatal(err)
	}
	chromeExt := with(laptopChrome, fingerprint.Features{"sc": "2560x1440", "sa": "2560x1400"})
	idExt, idSaf, idInt := opentivec.NewDeviceID(), opentivec.NewDeviceID(), opentivec.NewDeviceID()
	_, _ = engMix.LinkMachines(t.Context(), reqWith(idExt), exit, chromeExt)
	_, _ = engMix.LinkMachines(t.Context(), reqWith(idSaf), exit, laptopSafari)
	got, err := engMix.LinkMachines(t.Context(), reqWith(idInt), exit, laptopChrome)
	if err != nil || !slices.Equal(got, []string{idSaf}) {
		t.Fatalf("three-way mixed sightings: got=%v want [%s], err=%v", got, idSaf, err)
	}

	// Case L (R1): standard SameMachine match must always rank ahead of a more recent hardware-only match.
	now := time.Now()
	engRank, err := opentivec.NewEngine(opentivec.Config{
		Secret: "secret", Store: memory.New(),
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	idSelfOld, idColleagueExt, idSelfCleared := opentivec.NewDeviceID(), opentivec.NewDeviceID(), opentivec.NewDeviceID()
	_, _ = engRank.LinkMachines(t.Context(), reqWith(idSelfOld), exit, laptopChrome)
	now = now.Add(time.Minute)
	_, _ = engRank.LinkMachines(t.Context(), reqWith(idColleagueExt), exit, chromeExt)
	now = now.Add(time.Minute)
	gotRank, err := engRank.LinkMachines(t.Context(), reqWith(idSelfCleared), exit, laptopChrome)
	if err != nil || len(gotRank) != 2 || gotRank[0] != idSelfOld || gotRank[1] != idColleagueExt {
		t.Fatalf("standard match must outrank newer hardware-only match: got=%v want [%s %s], err=%v", gotRank, idSelfOld, idColleagueExt, err)
	}

	// Case K3 (R2): mutually incompatible hardware-only candidates must be dropped rather than picking one arbitrarily.
	engConflict, err := opentivec.NewEngine(opentivec.Config{Secret: "secret", Store: memory.New()})
	if err != nil {
		t.Fatal(err)
	}
	candX := with(laptopChrome, fingerprint.Features{"pr": "1", "cv": "cv-x", "tz": "tz-x", "sc": "1280x720"})
	candY := with(laptopChrome, fingerprint.Features{"pr": "1", "cv": "cv-y", "tz": "tz-y", "sc": "1280x720"})
	candZ := with(laptopChrome, fingerprint.Features{"pr": "2", "cv": "cv-z", "tz": "tz-z", "sc": "1920x1080"})
	if !fingerprint.SameHardware(candX, candZ) || !fingerprint.SameHardware(candY, candZ) || fingerprint.SameHardware(candX, candY) {
		t.Fatal("precondition failed for K3")
	}
	idX, idY, idZ := opentivec.NewDeviceID(), opentivec.NewDeviceID(), opentivec.NewDeviceID()
	_, _ = engConflict.LinkMachines(t.Context(), reqWith(idX), exit, candX)
	_, _ = engConflict.LinkMachines(t.Context(), reqWith(idY), exit, candY)
	if gotK3, err := engConflict.LinkMachines(t.Context(), reqWith(idZ), exit, candZ); err != nil || len(gotK3) != 0 {
		t.Fatalf("conflicting hardware-only candidates returned %v, want empty, err=%v", gotK3, err)
	}
}

func TestLinkMachinesDualScreenAcrossShells(t *testing.T) {
	const exit = "171.212.112.121"
	reqWith := func(id string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "https://example.com/", nil)
		r.AddCookie(&http.Cookie{
			Name:  opentivec.DefaultDeviceCookieName,
			Value: opentivec.SealDeviceToken("secret", "example.com", id, time.Now().Add(opentivec.DefaultDeviceLifetime)),
		})
		return r
	}

	// Real-world laptop: Chrome 159 on external 2K monitor (2560x1440 @ 1x) +
	// WeChat XWeb Chr144 on built-in screen (1707x1067 @ 1.5x).
	chromeExt := fingerprint.Features{
		"gl": "rtx3060m", "gp": "gp3060", "gx": "gx3060", "ft": "ft_roboto", "hc": "20", "dm": "16",
		"pf": "win32", "mp": "mp_159", "mc": "mc_full", "cv": "cv_same", "au": "au_chrome",
		"tz": "shanghai", "to": "-480", "it": "it1", "vo": "vo_google", "sr": "blink",
		"wg": "ampere", "sv": "win11_19", "sc": "2560x1440", "sa": "2560x1392",
		"cd": "24", "pr": "1", "tp": "10", "pt": "101", "lg": "zh_en_ja", "sq": "33",
	}
	wechatInner := with(chromeExt, fingerprint.Features{
		"dm": "8", "mp": "mp_144", "au": "au_xweb", "vo": "vo_ms", "sv": "",
		"sc": "1707x1067", "sa": "1707x1019", "pr": "1.5", "lg": "zh_only", "sq": "38",
	})
	delete(wechatInner, "sv")
	otherPC := with(wechatInner, fingerprint.Features{"gl": "rtx4070", "gp": "gp4070", "wg": "lovelace"})

	now := time.Now()
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "secret", Store: memory.New(),
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	idWeChat, idOther, idChrome := opentivec.NewDeviceID(), opentivec.NewDeviceID(), opentivec.NewDeviceID()
	_, _ = eng.LinkMachines(t.Context(), reqWith(idWeChat), exit, wechatInner)
	now = now.Add(time.Second)
	_, _ = eng.LinkMachines(t.Context(), reqWith(idOther), exit, otherPC)
	now = now.Add(time.Second)
	got, err := eng.LinkMachines(t.Context(), reqWith(idChrome), exit, chromeExt)
	if err != nil || !slices.Equal(got, []string{idWeChat}) {
		t.Fatalf("dual-screen Chrome -> WeChat link = %v, want [%s], err=%v", got, idWeChat, err)
	}

	// Same-screen SameMachineBuild must outrank a more recent cross-screen SameMachineBuild.
	now = time.Now()
	engRank, err := opentivec.NewEngine(opentivec.Config{
		Secret: "secret", Store: memory.New(),
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	wechatExt := with(wechatInner, fingerprint.Features{"sc": "2560x1440", "sa": "2560x1392", "pr": "1"})
	idSameScreen, idCrossScreen, idCur := opentivec.NewDeviceID(), opentivec.NewDeviceID(), opentivec.NewDeviceID()
	_, _ = engRank.LinkMachines(t.Context(), reqWith(idSameScreen), exit, wechatExt)
	now = now.Add(time.Minute)
	_, _ = engRank.LinkMachines(t.Context(), reqWith(idCrossScreen), exit, wechatInner)
	now = now.Add(time.Minute)
	gotRank, err := engRank.LinkMachines(t.Context(), reqWith(idCur), exit, chromeExt)
	if err != nil || len(gotRank) != 2 || gotRank[0] != idSameScreen || gotRank[1] != idCrossScreen {
		t.Fatalf("same-screen build must outrank newer cross-screen build: got=%v want [%s %s], err=%v", gotRank, idSameScreen, idCrossScreen, err)
	}

	// Three-way isolation: a conflicting cross-screen SameMachineBuild candidate must not clear
	// an already-valid SameHardware match (cur=chromeExt, A=same Chrome with different tz/to via
	// SameHardware, B=wechatInner with cur's tz via cross-screen SameMachineBuild; A~B fails).
	engIsolate, err := opentivec.NewEngine(opentivec.Config{Secret: "secret", Store: memory.New()})
	if err != nil {
		t.Fatal(err)
	}
	chromeDiffTZ := with(chromeExt, fingerprint.Features{"tz": "tokyo", "to": "-540", "sc": "1920x1080"})
	idHW, idCrossB, idCurIso := opentivec.NewDeviceID(), opentivec.NewDeviceID(), opentivec.NewDeviceID()
	_, _ = engIsolate.LinkMachines(t.Context(), reqWith(idHW), exit, chromeDiffTZ)
	_, _ = engIsolate.LinkMachines(t.Context(), reqWith(idCrossB), exit, wechatInner)
	if gotIso, err := engIsolate.LinkMachines(t.Context(), reqWith(idCurIso), exit, chromeExt); err != nil || !slices.Equal(gotIso, []string{idHW}) {
		t.Fatalf("cross-screen build conflict must not clear valid SameHardware match: got=%v want [%s], err=%v", gotIso, idHW, err)
	}

	// Custom FingerprintProfile must not be bypassed by cross-screen SameMachineBuild.
	strictProf := fingerprint.DefaultBrowserProfile()
	strictProf.SameThreshold = 0.99
	engStrict, err := opentivec.NewEngine(opentivec.Config{
		Secret: "secret", Store: memory.New(), FingerprintProfile: strictProf,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = engStrict.LinkMachines(t.Context(), reqWith(idWeChat), exit, wechatInner)
	if gotStrict, err := engStrict.LinkMachines(t.Context(), reqWith(idChrome), exit, chromeExt); err != nil || len(gotStrict) != 0 {
		t.Fatalf("custom profile bypassed by cross-screen SameMachineBuild: got=%v err=%v", gotStrict, err)
	}
}
