package memory_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/store/memory"
)

func makeFeatures(seed string) fingerprint.Features {
	codes := []string{
		"gl", "gp", "gx", "ft", "hc", "dm", "pf", "mp", "mc",
		"cv", "au", "tz", "to", "it", "vo", "sr",
		"sc", "sa", "cd", "pr", "tp", "pt", "lg", "sq",
	}
	f := make(fingerprint.Features, len(codes))
	for _, c := range codes {
		f[c] = fmt.Sprintf("%s-%s", seed, c)
	}
	return f
}

func TestPutLookupJoinAndMatchedKind(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev1", Label: "d1", TTLMs: (10 * time.Minute).Milliseconds()}
	ip := opentivec.Identifier{Kind: opentivec.KindIP, Digest: "ip1", Label: "1.2.3.4", TTLMs: (5 * time.Minute).Milliseconds()}
	subj := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "sub1", Label: "u1", TTLMs: (15 * time.Minute).Milliseconds()}

	ban := opentivec.Ban{Host: "Example.COM:443", Tenant: "t1", Source: "behavior", Reason: "abuse"}
	ent1, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev, ip}, now)
	if err != nil {
		t.Fatalf("PutBan: %v", err)
	}
	if len(ent1) != 16 {
		t.Fatalf("expected 16-char hex entity ID, got %q", ent1)
	}

	// Pass IP before Device: MatchedKind must still be the strongest matching identifier (device).
	hits, releasedMs, err := s.LookupBans(ctx, "example.com:443", "t1", []opentivec.Identifier{ip, dev}, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("LookupBans: %v", err)
	}
	if releasedMs != 0 {
		t.Fatalf("expected releasedMs=0, got %d", releasedMs)
	}
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d", len(hits))
	}
	if hits[0].Entity != ent1 || hits[0].MatchedKind != opentivec.KindDevice || hits[0].Source != "behavior" {
		t.Fatalf("unexpected hit: %+v", hits[0])
	}
	if hits[0].Left != 9*time.Minute {
		t.Fatalf("expected 9m left, got %v", hits[0].Left)
	}

	// Joining existing entity with subject should return same entity ID and extend expiry.
	ent2, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev, subj}, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("PutBan join: %v", err)
	}
	if ent2 != ent1 {
		t.Fatalf("expected joined entity %q, got %q", ent1, ent2)
	}
	hits, _, err = s.LookupBans(ctx, "example.com:443", "t1", []opentivec.Identifier{ip, dev, subj}, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("LookupBans after join: %v", err)
	}
	if len(hits) != 1 || hits[0].MatchedKind != opentivec.KindSubject {
		t.Fatalf("expected single hit with subject matched kind, got %+v", hits)
	}
	if hits[0].Left != 14*time.Minute {
		t.Fatalf("expected 14m left after join, got %v", hits[0].Left)
	}

	// Tenant-scoped ban appears after site-scoped ban.
	tenantBan := opentivec.Ban{Host: "other.com", Tenant: "t1", Source: "manual", TenantScope: true}
	tEnt, err := s.PutBan(ctx, tenantBan, []opentivec.Identifier{subj}, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("PutBan tenant: %v", err)
	}
	hits, _, err = s.LookupBans(ctx, "example.com:443", "t1", []opentivec.Identifier{subj}, now.Add(3*time.Minute))
	if err != nil {
		t.Fatalf("LookupBans site+tenant: %v", err)
	}
	if len(hits) != 2 || hits[0].Entity != ent1 || hits[1].Entity != tEnt {
		t.Fatalf("expected site hit first then tenant hit, got %+v", hits)
	}
}

func TestEscalationCapsAndGraceKey(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev-esc", Label: "d", TTLMs: (10 * time.Minute).Milliseconds()}
	ban := opentivec.Ban{Host: "a.com", Source: "behavior"}

	// 1st ban: level 1 -> 10m
	e1, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev}, now)
	if err != nil || e1 == "" {
		t.Fatalf("1st PutBan failed: %q, %v", e1, err)
	}
	recs, err := s.ListBans(ctx, opentivec.SiteScope("a.com"), now)
	if err != nil || len(recs) != 1 || recs[0].Level != 1 {
		t.Fatalf("expected level 1, got %+v, err=%v", recs, err)
	}

	// GraceKey skips PutBan without escalating.
	t2 := now.Add(20 * time.Minute)
	s.SetGrace("grace:1", 5*time.Minute, t2)
	graceBan := ban
	graceBan.GraceKey = "grace:1"
	skipped, err := s.PutBan(ctx, graceBan, []opentivec.Identifier{dev}, t2.Add(time.Minute))
	if err != nil || skipped != "" {
		t.Fatalf("expected grace skip, got %q, %v", skipped, err)
	}

	// 2nd ban after expiry: level 2 -> 20m
	t3 := t2.Add(10 * time.Minute)
	e2, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev}, t3)
	if err != nil || e2 == "" || e2 == e1 {
		t.Fatalf("2nd PutBan failed: %q, %v", e2, err)
	}
	hits, _, err := s.LookupBans(ctx, "a.com", "", []opentivec.Identifier{dev}, t3)
	if err != nil || len(hits) != 1 || hits[0].Left != 20*time.Minute {
		t.Fatalf("expected 20m escalated TTL, got %+v, err=%v", hits, err)
	}

	// 3rd ban after expiry: level 3 -> 40m
	t4 := t3.Add(30 * time.Minute)
	_, err = s.PutBan(ctx, ban, []opentivec.Identifier{dev}, t4)
	if err != nil {
		t.Fatalf("3rd PutBan: %v", err)
	}
	hits, _, _ = s.LookupBans(ctx, "a.com", "", []opentivec.Identifier{dev}, t4)
	if len(hits) != 1 || hits[0].Left != 40*time.Minute {
		t.Fatalf("expected 40m escalated TTL, got %+v", hits)
	}

	// Cap at 7 days and min 1s.
	huge := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev-huge", Label: "h", TTLMs: (10 * 24 * time.Hour).Milliseconds()}
	_, _ = s.PutBan(ctx, ban, []opentivec.Identifier{huge}, t4)
	hits, _, _ = s.LookupBans(ctx, "a.com", "", []opentivec.Identifier{huge}, t4)
	if len(hits) != 1 || hits[0].Left != 7*24*time.Hour {
		t.Fatalf("expected 7d cap, got %+v", hits)
	}

	tiny := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev-tiny", Label: "t", TTLMs: 100}
	_, _ = s.PutBan(ctx, ban, []opentivec.Identifier{tiny}, t4)
	hits, _, _ = s.LookupBans(ctx, "a.com", "", []opentivec.Identifier{tiny}, t4)
	if len(hits) != 1 || hits[0].Left != time.Second {
		t.Fatalf("expected 1s min, got %+v", hits)
	}

	// After 7-day history window, escalation resets to level 1.
	t5 := t4.Add(8 * 24 * time.Hour)
	_, err = s.PutBan(ctx, ban, []opentivec.Identifier{dev}, t5)
	if err != nil {
		t.Fatalf("reset PutBan: %v", err)
	}
	hits, _, _ = s.LookupBans(ctx, "a.com", "", []opentivec.Identifier{dev}, t5)
	if len(hits) != 1 || hits[0].Left != 10*time.Minute {
		t.Fatalf("expected reset to 10m after 7d window, got %+v", hits)
	}
}

func TestFlaggedInheritAndLift(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	dev1 := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d1", Label: "d1", TTLMs: (10 * time.Minute).Milliseconds()}
	dev2 := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d2", Label: "d2"}
	subj := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "u1", Label: "u1"}

	owner := opentivec.Owner("a.com", "t1")
	_ = s.Link(ctx, owner, dev1, subj, time.Hour, true, now)

	ban := opentivec.Ban{Host: "a.com", Tenant: "t1", Source: "behavior"}
	ent, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev1}, now)
	if err != nil {
		t.Fatalf("PutBan: %v", err)
	}

	// InheritBan copies ban to dev2 for remaining TTL and marks Linked.
	tInherit := now.Add(3 * time.Minute)
	if err := s.InheritBan(ctx, "a.com", "t1", dev1, dev2, tInherit); err != nil {
		t.Fatalf("InheritBan: %v", err)
	}
	hits, _, err := s.LookupBans(ctx, "a.com", "t1", []opentivec.Identifier{dev2}, tInherit)
	if err != nil || len(hits) != 1 || hits[0].Entity != ent {
		t.Fatalf("expected inherited hit on dev2, got %+v, err=%v", hits, err)
	}
	recs, _ := s.ListBans(ctx, opentivec.SiteScope("a.com"), tInherit)
	if len(recs) != 1 || len(recs[0].Identifiers) != 2 || !recs[0].Identifiers[1].Linked {
		t.Fatalf("expected dev2 appended as Linked, got %+v", recs)
	}

	// Flagged is true while banned and after ban expires (within 7d history).
	flagged, err := s.Flagged(ctx, "a.com", "t1", dev1, tInherit)
	if err != nil || !flagged {
		t.Fatalf("expected flagged=true while banned")
	}
	flagged, err = s.Flagged(ctx, "a.com", "t1", dev1, now.Add(20*time.Minute))
	if err != nil || !flagged {
		t.Fatalf("expected flagged=true from 7d history after ban expires")
	}

	// LiftEntity clears pointers, history, edges, and writes 10m release mark.
	tLift := now.Add(4 * time.Minute)
	if err := s.LiftEntity(ctx, opentivec.SiteScope("a.com"), ent, tLift); err != nil {
		t.Fatalf("LiftEntity: %v", err)
	}
	hits, relMs, err := s.LookupBans(ctx, "a.com", "t1", []opentivec.Identifier{dev1, dev2}, tLift.Add(time.Minute))
	if err != nil || len(hits) != 0 {
		t.Fatalf("expected no hits after lift, got %+v, err=%v", hits, err)
	}
	if relMs != tLift.UnixMilli() {
		t.Fatalf("expected releasedMs=%d, got %d", tLift.UnixMilli(), relMs)
	}

	// Release mark expires after 10 minutes.
	_, relMsExpired, _ := s.LookupBans(ctx, "a.com", "t1", []opentivec.Identifier{dev1}, tLift.Add(11*time.Minute))
	if relMsExpired != 0 {
		t.Fatalf("expected release mark expired, got %d", relMsExpired)
	}

	// History cleared -> Flagged is false.
	flagged, _ = s.Flagged(ctx, "a.com", "t1", dev1, tLift.Add(time.Minute))
	if flagged {
		t.Fatalf("expected flagged=false after lift")
	}

	// Edges cleared -> Linked returns nothing for dev1.
	linked, _ := s.Linked(ctx, owner, []opentivec.Identifier{dev1}, nil, tLift.Add(time.Minute))
	if len(linked) != 0 {
		t.Fatalf("expected edges cleared after lift, got %+v", linked)
	}
}

func TestLinkSpreadAndCap(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	owner := "a.com"

	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d1", Label: "d1"}
	subj := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "u1", Label: "u1"}
	ip := opentivec.Identifier{Kind: opentivec.KindIP, Digest: "ip1", Label: "1.2.3.4"}

	_ = s.Link(ctx, owner, dev, subj, time.Hour, true, now)
	_ = s.Link(ctx, owner, dev, ip, time.Hour, true, now)

	// Device spreads to subject and ip.
	got, err := s.Linked(ctx, owner, []opentivec.Identifier{dev}, nil, now)
	if err != nil || len(got) != 2 {
		t.Fatalf("expected 2 linked from device, got %+v, err=%v", got, err)
	}
	for _, id := range got {
		if !id.Linked {
			t.Fatalf("expected Linked=true on %+v", id)
		}
	}

	// Subject spreads to device only.
	got, _ = s.Linked(ctx, owner, []opentivec.Identifier{subj}, nil, now)
	if len(got) != 1 || got[0].Kind != opentivec.KindDevice {
		t.Fatalf("expected 1 device linked from subject, got %+v", got)
	}

	// IP never spreads.
	got, _ = s.Linked(ctx, owner, []opentivec.Identifier{ip}, nil, now)
	if len(got) != 0 {
		t.Fatalf("expected IP never spreads, got %+v", got)
	}

	// Cap at 64 edges per node.
	devCap := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dcap", Label: "dcap"}
	for i := range 70 {
		u := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: fmt.Sprintf("u%02d", i), Label: "u"}
		_ = s.Link(ctx, owner, devCap, u, time.Hour, false, now.Add(time.Duration(i)*time.Second))
	}
	got, _ = s.Linked(ctx, owner, []opentivec.Identifier{devCap}, nil, now.Add(2*time.Minute))
	if len(got) != 64 {
		t.Fatalf("expected 64 capped edges, got %d", len(got))
	}
}

func TestFingerprintStoreChurnRecoverAndConflict(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	owner := "t:1"

	f1 := makeFeatures("machine-a")
	churn, err := s.StoreFingerprint(ctx, owner, "dig-a", "id-a", f1, "1.2.3.0", nil, now)
	if err != nil || churn != 0 {
		t.Fatalf("initial StoreFingerprint: churn=%d, err=%v", churn, err)
	}

	// Unique recovery via network.
	match, err := s.RecoverFingerprint(ctx, owner, f1, "1.2.3.0", nil, nil, now.Add(time.Hour))
	if err != nil || match.ID != "id-a" || match.Device != "dig-a" || match.Account {
		t.Fatalf("expected network recovery match, got %+v, err=%v", match, err)
	}

	// Recovery via accountDevices sets Account=true, and duplicate in network does not conflict.
	match, err = s.RecoverFingerprint(ctx, owner, f1, "1.2.3.0", []string{"dig-a"}, nil, now.Add(time.Hour))
	if err != nil || match.ID != "id-a" || !match.Account {
		t.Fatalf("expected account recovery match, got %+v, err=%v", match, err)
	}

	// Conflict abort: another distinct device ID with identical fingerprint on same network.
	_, err = s.StoreFingerprint(ctx, owner, "dig-b", "id-b", f1, "1.2.3.0", nil, now.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("StoreFingerprint b: %v", err)
	}
	match, err = s.RecoverFingerprint(ctx, owner, f1, "1.2.3.0", nil, nil, now.Add(3*time.Hour))
	if err != nil || match.ID != "" {
		t.Fatalf("expected strict abort on conflict, got %+v, err=%v", match, err)
	}

	// Churn detection when features change drastically.
	fOther := makeFeatures("completely-different")
	churn, err = s.StoreFingerprint(ctx, owner, "dig-a", "id-a", fOther, "1.2.3.0", nil, now.Add(4*time.Hour))
	if err != nil || churn != 1 {
		t.Fatalf("expected churn=1, got %d, err=%v", churn, err)
	}
	churn, err = s.StoreFingerprint(ctx, owner, "dig-a", "id-a", f1, "1.2.3.0", nil, now.Add(5*time.Hour))
	if err != nil || churn != 2 {
		t.Fatalf("expected churn=2, got %d, err=%v", churn, err)
	}
}

func TestLinkedCustomSpreads(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	owner := "a.com"

	apiKey := opentivec.Identifier{Kind: "api_key", Digest: "k1", Label: "k1"}
	appDev := opentivec.Identifier{Kind: "app_device", Digest: "ad1", Label: "ad1"}
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d1", Label: "d1"}
	subj := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "u1", Label: "u1"}
	ip := opentivec.Identifier{Kind: opentivec.KindIP, Digest: "ip1", Label: "1.2.3.4"}

	_ = s.Link(ctx, owner, apiKey, ip, time.Hour, true, now)
	_ = s.Link(ctx, owner, apiKey, subj, time.Hour, true, now)
	_ = s.Link(ctx, owner, appDev, subj, time.Hour, true, now)
	_ = s.Link(ctx, owner, appDev, ip, time.Hour, true, now)
	_ = s.Link(ctx, owner, dev, subj, time.Hour, true, now)

	customSpreads := map[string][]string{
		"api_key":    {opentivec.KindIP},
		"app_device": {opentivec.KindSubject, opentivec.KindIP},
	}

	// api_key spreads only to ip, not subject.
	got, err := s.Linked(ctx, owner, []opentivec.Identifier{apiKey}, customSpreads, now)
	if err != nil || len(got) != 1 || got[0].Kind != opentivec.KindIP || got[0].Digest != "ip1" || !got[0].Linked {
		t.Fatalf("expected api_key -> [ip], got %+v, err=%v", got, err)
	}

	// app_device spreads to both subject and ip.
	got, err = s.Linked(ctx, owner, []opentivec.Identifier{appDev}, customSpreads, now)
	if err != nil || len(got) != 2 {
		t.Fatalf("expected app_device -> [subject, ip], got %+v, err=%v", got, err)
	}

	// device is not in customSpreads, so it does not spread.
	got, err = s.Linked(ctx, owner, []opentivec.Identifier{dev}, customSpreads, now)
	if err != nil || len(got) != 0 {
		t.Fatalf("expected device not to spread under customSpreads, got %+v, err=%v", got, err)
	}

	// Empty non-nil spreads disables all spreading (distinct from nil default).
	got, err = s.Linked(ctx, owner, []opentivec.Identifier{dev}, map[string][]string{}, now)
	if err != nil || len(got) != 0 {
		t.Fatalf("expected empty spreads to return nothing, got %+v, err=%v", got, err)
	}
}

func TestFingerprintCustomProfile(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	owner := "t:mobile"

	mobileProfile := &fingerprint.Profile{
		Weights: map[string]int{
			"model":  3,
			"os":     3,
			"screen": 2,
			"lang":   1,
		},
		SameThreshold:  0.75,
		StableWeight:   3,
		MinStableEqual: 2,
		MinCommon:      3,
		ChurnThreshold: 0.5,
	}

	f1 := fingerprint.Features{
		"model":  "m-1",
		"os":     "ios-18",
		"screen": "1179x2556",
		"lang":   "zh-CN",
	}
	churn, err := s.StoreFingerprint(ctx, owner, "dig-m1", "id-m1", f1, "10.0.1.0", mobileProfile, now)
	if err != nil || churn != 0 {
		t.Fatalf("initial StoreFingerprint: churn=%d, err=%v", churn, err)
	}

	// Default browser profile cannot match 4-feature mobile fingerprint.
	match, err := s.RecoverFingerprint(ctx, owner, f1, "10.0.1.0", nil, nil, now.Add(time.Minute))
	if err != nil || match.ID != "" {
		t.Fatalf("expected no match under default browser profile, got %+v, err=%v", match, err)
	}

	// Custom mobile profile matches even when low-weight feature (lang) changes (8/9 = 0.89 >= 0.75, stable=2, common=4).
	fMinor := fingerprint.Features{
		"model":  "m-1",
		"os":     "ios-18",
		"screen": "1179x2556",
		"lang":   "en-US",
	}
	match, err = s.RecoverFingerprint(ctx, owner, fMinor, "10.0.1.0", nil, mobileProfile, now.Add(2*time.Minute))
	if err != nil || match.ID != "id-m1" || match.Device != "dig-m1" {
		t.Fatalf("expected match under mobile profile, got %+v, err=%v", match, err)
	}

	// Changing a stable feature fails MinStableEqual (1 < 2) and SameThreshold (6/9 < 0.75).
	fDiffStable := fingerprint.Features{
		"model":  "m-2",
		"os":     "ios-18",
		"screen": "1179x2556",
		"lang":   "zh-CN",
	}
	match, err = s.RecoverFingerprint(ctx, owner, fDiffStable, "10.0.1.0", nil, mobileProfile, now.Add(3*time.Minute))
	if err != nil || match.ID != "" {
		t.Fatalf("expected no match when stable feature differs, got %+v, err=%v", match, err)
	}

	// Minor change does not trigger churn.
	churn, err = s.StoreFingerprint(ctx, owner, "dig-m1", "id-m1", fMinor, "10.0.1.0", mobileProfile, now.Add(4*time.Minute))
	if err != nil || churn != 0 {
		t.Fatalf("expected churn=0 for minor change, got %d, err=%v", churn, err)
	}

	// Drastic change triggers churn under mobile profile (share 1/9 < 0.5, common 4 >= 3).
	fChurn := fingerprint.Features{
		"model":  "m-99",
		"os":     "android-15",
		"screen": "1080x2400",
		"lang":   "en-US",
	}
	churn, err = s.StoreFingerprint(ctx, owner, "dig-m1", "id-m1", fChurn, "10.0.1.0", mobileProfile, now.Add(5*time.Minute))
	if err != nil || churn != 1 {
		t.Fatalf("expected churn=1 under mobile profile, got %d, err=%v", churn, err)
	}
}

func TestTwinProbation(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	tOrig := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	tRec := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	if err := s.MarkRecovered(ctx, "a.com", "dev1", tRec); err != nil {
		t.Fatalf("MarkRecovered: %v", err)
	}

	// Before original appears, recovered token is not yet twinned.
	twin, err := s.CheckTwin(ctx, "a.com", "dev1", tRec, tRec.Add(time.Minute))
	if err != nil || twin {
		t.Fatalf("expected twin=false before original appears, got %v, err=%v", twin, err)
	}

	// Original browser shows up with older token: marks twinned, returns false for itself.
	twin, err = s.CheckTwin(ctx, "a.com", "dev1", tOrig, tRec.Add(2*time.Minute))
	if err != nil || twin {
		t.Fatalf("expected twin=false for original browser, got %v, err=%v", twin, err)
	}

	// Now recovered copy returns true.
	twin, err = s.CheckTwin(ctx, "a.com", "dev1", tRec, tRec.Add(3*time.Minute))
	if err != nil || !twin {
		t.Fatalf("expected twin=true for recovered copy, got %v, err=%v", twin, err)
	}

	// After 7-day probation expires, returns false.
	twin, err = s.CheckTwin(ctx, "a.com", "dev1", tRec, tRec.Add(8*24*time.Hour))
	if err != nil || twin {
		t.Fatalf("expected twin=false after 7d probation, got %v, err=%v", twin, err)
	}
}

func TestBusyEgress(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	window := 24 * time.Hour

	for i := range 4 {
		busy, err := s.RecordEgressDevice(ctx, "a.com", "ip1", fmt.Sprintf("d%d", i), window, 5, now)
		if err != nil || busy {
			t.Fatalf("device %d: expected busy=false, got %v, err=%v", i, busy, err)
		}
	}
	// Duplicate device does not trigger threshold.
	busy, _ := s.RecordEgressDevice(ctx, "a.com", "ip1", "d0", window, 5, now.Add(time.Minute))
	if busy {
		t.Fatalf("duplicate device should not trigger busy")
	}
	// 5th distinct device triggers busy.
	busy, err := s.RecordEgressDevice(ctx, "a.com", "ip1", "d4", window, 5, now.Add(2*time.Minute))
	if err != nil || !busy {
		t.Fatalf("5th device: expected busy=true, got %v, err=%v", busy, err)
	}
	isBusy, err := s.IsBusyEgress(ctx, "a.com", "ip1", now.Add(time.Hour))
	if err != nil || !isBusy {
		t.Fatalf("expected IsBusyEgress=true, got %v, err=%v", isBusy, err)
	}
	// Expires after window.
	isBusy, _ = s.IsBusyEgress(ctx, "a.com", "ip1", now.Add(25*time.Hour))
	if isBusy {
		t.Fatalf("expected IsBusyEgress=false after window")
	}
}

func TestConcurrentAccess(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			id := opentivec.Identifier{
				Kind:   opentivec.KindDevice,
				Digest: fmt.Sprintf("dev-%d", n),
				Label:  "d",
				TTLMs:  (5 * time.Minute).Milliseconds(),
			}
			ent, _ := s.PutBan(ctx, opentivec.Ban{Host: "a.com"}, []opentivec.Identifier{id}, now)
			_, _, _ = s.LookupBans(ctx, "a.com", "", []opentivec.Identifier{id}, now)
			_, _ = s.ListBans(ctx, "a.com", now)
			_ = s.LiftEntity(ctx, "a.com", ent, now)
		}(i)
	}
	wg.Wait()
}
