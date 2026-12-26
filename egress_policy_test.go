package opentivec

import (
	"testing"
	"time"
)

func TestEgressIsolationPolicy_OfficeNATProtectsEstablishedDevices(t *testing.T) {
	policy := DefaultEgressIsolationPolicy()

	// Scenario: 200 office employees share one busy NAT egress IP.
	// An attacker behind the same NAT triggers an active incident / IP hit.
	// 1. Established benign employee (verified subject + mature device): MUST be allowed and protected.
	employeeTrust := AssessTrust(TrustInput{
		HasVerifiedSubject: true,
		HasDeviceIdentity:  true,
		DeviceAge:          48 * time.Hour,
		CleanHistoryAge:    48 * time.Hour,
	}, TrustConfig{})

	empDec := policy.Evaluate(EgressEvaluationInput{
		SharedNetwork:        true,
		SharedReason:         SharedReasonBusyEgress,
		BusyEgress:           true,
		HasVerifiedSubject:   true,
		HasDeviceIdentity:    true,
		DeviceAge:            48 * time.Hour,
		Trust:                employeeTrust,
		EgressIncidentActive: true,
		EgressIPHitOnly:      true,
	})
	if empDec.Action != ActionAllow || !empDec.Protected || empDec.AllowIPBan || empDec.Scope != IsolationScopeNone {
		t.Fatalf("established employee on busy NAT must not be collaterally impacted: %+v", empDec)
	}

	// 2. Established unauthenticated office browser (clean 2h device token, < 6h TrustConfig.MinDeviceAge):
	//    Still protected by MinEstablishedDeviceAge (1h) against IP-level collateral impact.
	guestDeviceTrust := AssessTrust(TrustInput{
		HasDeviceIdentity: true,
		DeviceAge:         2 * time.Hour,
	}, TrustConfig{})
	guestDec := policy.Evaluate(EgressEvaluationInput{
		SharedNetwork:        true,
		SharedReason:         SharedReasonConfiguredCIDR,
		HasDeviceIdentity:    true,
		DeviceAge:            2 * time.Hour,
		Trust:                guestDeviceTrust,
		EgressIncidentActive: true,
		EgressIPHitOnly:      true,
	})
	if guestDec.Action != ActionAllow || !guestDec.Protected || guestDec.AllowIPBan {
		t.Fatalf("established 2h office device must be protected behind configured corporate NAT: %+v", guestDec)
	}

	// 3. Fresh/unverified newcomer behind the same incident-active NAT:
	//    Targeted challenge only (unverified_only), never IP ban.
	newcomerDec := policy.Evaluate(EgressEvaluationInput{
		SharedNetwork:        true,
		SharedReason:         SharedReasonBusyEgress,
		BusyEgress:           true,
		EgressIncidentActive: true,
	})
	if newcomerDec.Action != ActionChallenge || newcomerDec.Scope != IsolationScopeUnverifiedOnly || newcomerDec.AllowIPBan || newcomerDec.Protected {
		t.Fatalf("unverified newcomer during NAT incident should get unverified_only challenge: %+v", newcomerDec)
	}
}

func TestEgressIsolationPolicy_OffendingEntityIsolatedWithoutIPBan(t *testing.T) {
	policy := DefaultEgressIsolationPolicy()
	highTrust := AssessTrust(TrustInput{
		HasVerifiedSubject: true,
		HasDeviceIdentity:  true,
		DeviceAge:          72 * time.Hour,
		CleanHistoryAge:    72 * time.Hour,
	}, TrustConfig{})

	// 1. Certain exploit from a compromised device behind corporate NAT:
	//    MUST block the device/account, MUST NOT allow IP ban.
	certainDec := policy.Evaluate(EgressEvaluationInput{
		SharedNetwork:      true,
		SharedReason:       SharedReasonBusyEgress,
		BusyEgress:         true,
		HasVerifiedSubject: true,
		HasDeviceIdentity:  true,
		DeviceAge:          72 * time.Hour,
		Trust:              highTrust,
		Certainty:          EvidenceCertain,
	})
	if certainDec.Action != ActionBlock || certainDec.Scope != IsolationScopeEntityOnly || certainDec.AllowIPBan {
		t.Fatalf("certain exploit behind shared NAT must isolate entity only without IP ban: %+v", certainDec)
	}

	// 2. Frozen risk ledger entity behind shared NAT: blocked with entity_only scope.
	frozenDec := policy.Evaluate(EgressEvaluationInput{
		SharedNetwork: true,
		SharedReason:  SharedReasonBusyEgress,
		BusyEgress:    true,
		Risk:          RiskSnapshot{Score: 95, Frozen: true},
	})
	if frozenDec.Action != ActionBlock || frozenDec.Scope != IsolationScopeEntityOnly || frozenDec.AllowIPBan {
		t.Fatalf("frozen entity behind shared NAT must isolate entity only: %+v", frozenDec)
	}

	// 3. Device carrying adversarial signal cannot claim protection even if caller passed high trust.
	spoofDec := policy.Evaluate(EgressEvaluationInput{
		SharedNetwork:        true,
		SharedReason:         SharedReasonBusyEgress,
		BusyEgress:           true,
		HasVerifiedSubject:   true,
		HasDeviceIdentity:    true,
		DeviceAge:            72 * time.Hour,
		Trust:                highTrust,
		Signals:              []string{SignalHeaderMismatch},
		EgressIncidentActive: true,
	})
	if spoofDec.Action != ActionChallenge || spoofDec.Scope != IsolationScopeEntityOnly || spoofDec.Protected || spoofDec.AllowIPBan {
		t.Fatalf("device with adversarial signal must be fail-closed challenged at entity scope: %+v", spoofDec)
	}

	// 4. Hard-vetoed trust (recent ban history) is never treated as established clean device.
	flaggedTrust := AssessTrust(TrustInput{
		HasVerifiedSubject: true,
		HasDeviceIdentity:  true,
		DeviceAge:          72 * time.Hour,
		Flagged:            true,
	}, TrustConfig{})
	flaggedDec := policy.Evaluate(EgressEvaluationInput{
		SharedNetwork:        true,
		SharedReason:         SharedReasonBusyEgress,
		BusyEgress:           true,
		HasDeviceIdentity:    true,
		DeviceAge:            72 * time.Hour,
		Trust:                flaggedTrust,
		EgressIncidentActive: true,
	})
	if flaggedDec.Action != ActionChallenge || flaggedDec.Protected {
		t.Fatalf("recently banned device must not receive established protection: %+v", flaggedDec)
	}
}

func TestEgressIsolationPolicy_IndividualIPAllowsIPBan(t *testing.T) {
	policy := DefaultEgressIsolationPolicy()
	if !policy.AllowsIPBan(false, false, "") {
		t.Fatal("individual IP should allow IP ban")
	}
	if policy.AllowsIPBan(true, false, SharedReasonConfiguredCIDR) {
		t.Fatal("shared egress must never allow IP ban")
	}

	dec := policy.Evaluate(EgressEvaluationInput{
		Certainty: EvidenceCertain,
	})
	if dec.Action != ActionBlock || dec.Scope != IsolationScopeEntityAndIP || !dec.AllowIPBan {
		t.Fatalf("individual IP certain exploit should allow entity_and_ip block: %+v", dec)
	}

	ipHitDec := policy.Evaluate(EgressEvaluationInput{
		EgressIPHitOnly: true,
	})
	if ipHitDec.Action != ActionBlock || ipHitDec.Scope != IsolationScopeEntityAndIP || !ipHitDec.AllowIPBan {
		t.Fatalf("individual IP ban hit should enforce block: %+v", ipHitDec)
	}
}

func TestRiskLedgerWithEgressPolicy_RepeatedFormSaveVsNATAttack(t *testing.T) {
	ledger := NewRiskLedger(DefaultRiskLedgerConfig())
	policy := DefaultEgressIsolationPolicy()
	base := time.Date(2026, 12, 25, 15, 0, 0, 0, time.UTC)

	empTrust := AssessTrust(TrustInput{
		HasVerifiedSubject: true,
		HasDeviceIdentity:  true,
		DeviceAge:          72 * time.Hour,
		CleanHistoryAge:    72 * time.Hour,
	}, TrustConfig{})

	// Employee behind corporate NAT repeatedly saves a form with special characters (12 clicks).
	formShape := ShapeDigest("POST", "/crm/notes", "ambiguous-sqli-quote")
	for i := range 12 {
		ts := base.Add(time.Duration(i) * 20 * time.Second)
		out := ledger.Record("emp:alice", RiskEvent{
			Shape:     formShape,
			Delta:     25,
			Certainty: EvidenceAmbiguous,
		}, ts)
		dec := policy.Evaluate(EgressEvaluationInput{
			SharedNetwork:      true,
			SharedReason:       SharedReasonBusyEgress,
			BusyEgress:         true,
			HasVerifiedSubject: true,
			HasDeviceIdentity:  true,
			DeviceAge:          72 * time.Hour,
			Trust:              empTrust,
			Risk:               out.RiskSnapshot,
			Certainty:          EvidenceAmbiguous,
		})
		if dec.Action != ActionMonitor || dec.AllowIPBan || !dec.Protected {
			t.Fatalf("employee retry %d should stay monitored & protected, got %+v (risk=%+v)", i+1, dec, out)
		}
	}

	// Meanwhile, an attacker behind the exact same NAT sends 4 distinct exploit probes -> isolated.
	var attackerOut RiskOutcome
	for i := range 4 {
		attackerOut = ledger.Record("soft:attacker", RiskEvent{
			Shape:     ShapeDigest("GET", "/probe", string(rune('a'+i))),
			Delta:     30,
			Certainty: EvidenceAmbiguous,
		}, base.Add(time.Duration(i)*time.Second))
	}
	attackerDec := policy.Evaluate(EgressEvaluationInput{
		SharedNetwork: true,
		SharedReason:  SharedReasonBusyEgress,
		BusyEgress:    true,
		Risk:          attackerOut.RiskSnapshot,
	})
	if attackerDec.Action != ActionBlock || attackerDec.Scope != IsolationScopeEntityOnly || attackerDec.AllowIPBan {
		t.Fatalf("attacker behind office NAT must be entity-isolated without IP ban: %+v", attackerDec)
	}

	// Alice's next normal request during the active NAT incident stays unaffected.
	aliceClean := policy.Evaluate(EgressEvaluationInput{
		SharedNetwork:        true,
		SharedReason:         SharedReasonBusyEgress,
		BusyEgress:           true,
		HasVerifiedSubject:   true,
		HasDeviceIdentity:    true,
		DeviceAge:            72 * time.Hour,
		Trust:                empTrust,
		Risk:                 ledger.Inspect("emp:alice", base.Add(5*time.Minute)),
		EgressIncidentActive: true,
		EgressIPHitOnly:      true,
	})
	if aliceClean.Action != ActionAllow || !aliceClean.Protected || aliceClean.AllowIPBan {
		t.Fatalf("alice must remain unaffected by attacker on same NAT: %+v", aliceClean)
	}
}

func TestEgressInputFromDecision(t *testing.T) {
	now := time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC)
	policy := DefaultEgressIsolationPolicy()

	// IP-only hit on busy egress for an established device -> allowed & protected.
	dec := Decision{
		DeviceID:      "dev-established",
		DeviceIssued:  now.Add(-3 * time.Hour),
		Subject:       "alice",
		SharedNetwork: true,
		SharedReason:  SharedReasonBusyEgress,
		BusyEgress:    true,
		Hits:          []Hit{{Entity: "e1", MatchedKind: KindIP}},
		Trust: AssessTrust(TrustInput{
			HasVerifiedSubject: true,
			HasDeviceIdentity:  true,
			DeviceAge:          3 * time.Hour,
		}, TrustConfig{}),
	}
	in := EgressInputFromDecision(dec, RiskSnapshot{}, "", now, nil)
	if !in.EgressIPHitOnly || in.EntityBanHit {
		t.Fatalf("expected IP-only hit classification, got %+v", in)
	}
	res := policy.Evaluate(in)
	if res.Action != ActionAllow || !res.Protected || res.AllowIPBan {
		t.Fatalf("expected busy egress established device to be protected: %+v", res)
	}

	// Custom TrustConfig passed to EgressInputFromDecision is preserved for collateral IP re-evaluation.
	strictTrust := &TrustConfig{MinDeviceAge: 1 * time.Hour, MatureDeviceAge: 2 * time.Hour, CleanHistoryHorizon: 2 * time.Hour}
	collateralDec := dec
	collateralDec.BusyEgress = false
	collateralDec.SharedReason = SharedReasonConfiguredCIDR
	collateralDec.Trust = TrustAssessment{Level: TrustNone, VetoReason: "active_ban"}
	inCustom := EgressInputFromDecision(collateralDec, RiskSnapshot{}, EvidenceAmbiguous, now, strictTrust)
	if inCustom.TrustConfig == nil || inCustom.TrustConfig.MinDeviceAge != time.Hour {
		t.Fatalf("expected TrustConfig to be propagated: %+v", inCustom.TrustConfig)
	}
	resCustom := policy.Evaluate(inCustom)
	if resCustom.Action != ActionMonitor || !resCustom.Protected {
		t.Fatalf("expected custom TrustConfig to yield TrustHigh -> ActionMonitor, got %+v", resCustom)
	}

	// Direct device ban hit on busy egress -> entity isolated, never bypassed.
	dec.Hits = []Hit{{Entity: "e2", MatchedKind: KindDevice}}
	inDirect := EgressInputFromDecision(dec, RiskSnapshot{}, "", now, nil)
	if inDirect.EgressIPHitOnly || !inDirect.EntityBanHit {
		t.Fatalf("expected direct entity ban hit classification, got %+v", inDirect)
	}
	resDirect := policy.Evaluate(inDirect)
	if resDirect.Action != ActionBlock || resDirect.Scope != IsolationScopeEntityOnly || resDirect.AllowIPBan {
		t.Fatalf("direct device ban hit must remain blocked at entity scope: %+v", resDirect)
	}
}

func TestDefaultEgressIsolationPolicy_IndependentBoolPointers(t *testing.T) {
	policy := DefaultEgressIsolationPolicy()
	if policy.ChallengeUnverifiedOnIncident == policy.ProtectAllSharedNetworks {
		t.Fatal("boolean policy switches must not alias the same pointer")
	}
	*policy.ChallengeUnverifiedOnIncident = false
	if !*policy.ProtectAllSharedNetworks {
		t.Fatal("mutating ChallengeUnverifiedOnIncident must not affect ProtectAllSharedNetworks")
	}
}

func TestEgressIsolationPolicy_SharedNATCollateralActiveBanVsEntityVeto(t *testing.T) {
	policy := DefaultEgressIsolationPolicy()

	// Collateral IP-only active_ban on static corporate NAT CIDR must not veto a clean established employee.
	cleanEmp := policy.Evaluate(EgressEvaluationInput{
		SharedNetwork:      true,
		SharedReason:       SharedReasonConfiguredCIDR,
		HasVerifiedSubject: true,
		HasDeviceIdentity:  true,
		DeviceAge:          24 * time.Hour,
		Trust:              TrustAssessment{Level: TrustNone, VetoReason: "active_ban"},
		EgressIPHitOnly:    true,
	})
	if cleanEmp.Action != ActionAllow || !cleanEmp.Protected || cleanEmp.AllowIPBan {
		t.Fatalf("clean established employee with collateral IP-only active_ban must be allowed: %+v", cleanEmp)
	}

	// Same collateral IP-only hit with TwinSplit must still be challenged at entity scope.
	twin := policy.Evaluate(EgressEvaluationInput{
		SharedNetwork:      true,
		SharedReason:       SharedReasonConfiguredCIDR,
		HasVerifiedSubject: true,
		HasDeviceIdentity:  true,
		DeviceAge:          24 * time.Hour,
		Trust:              TrustAssessment{Level: TrustNone, VetoReason: "active_ban"},
		TwinSplit:          true,
		EgressIPHitOnly:    true,
	})
	if twin.Action != ActionChallenge || twin.Scope != IsolationScopeEntityOnly || twin.Protected {
		t.Fatalf("twin_split must never receive collateral protection: %+v", twin)
	}

	// Same collateral IP-only hit with EntityFlagged (recent ban history) must not be protected.
	flagged := policy.Evaluate(EgressEvaluationInput{
		SharedNetwork:      true,
		SharedReason:       SharedReasonConfiguredCIDR,
		HasVerifiedSubject: true,
		HasDeviceIdentity:  true,
		DeviceAge:          24 * time.Hour,
		Trust:              TrustAssessment{Level: TrustNone, VetoReason: "active_ban"},
		EntityFlagged:      true,
		EgressIPHitOnly:    true,
	})
	if flagged.Action != ActionChallenge || flagged.Protected {
		t.Fatalf("flagged entity must never receive collateral protection: %+v", flagged)
	}
}

func TestEgressIsolationPolicy_UnknownSignalsWithholdTrust(t *testing.T) {
	established := EgressEvaluationInput{
		SharedNetwork:      true,
		SharedReason:       SharedReasonConfiguredCIDR,
		HasVerifiedSubject: true,
		HasDeviceIdentity:  true,
		DeviceAge:          72 * time.Hour,
		Trust:              TrustAssessment{Level: TrustHigh, Score: 1},
	}
	ambiguous := established
	ambiguous.Certainty = EvidenceAmbiguous
	ipHit := established
	ipHit.EgressIPHitOnly = true
	incident := established
	incident.EgressIncidentActive = true
	incident.Trust = TrustAssessment{} // protected by device age alone

	for _, tc := range []struct {
		name           string
		in             EgressEvaluationInput
		known, unknown PolicyAction
	}{
		{"ambiguous evidence", ambiguous, ActionMonitor, ActionBlock},
		{"IP hit", ipHit, ActionAllow, ActionChallenge},
		{"incident on the egress", incident, ActionAllow, ActionChallenge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if dec := DefaultEgressIsolationPolicy().Evaluate(tc.in); dec.Action != tc.known || !dec.Protected {
				t.Fatalf("known signals: %+v, want %s and protected", dec, tc.known)
			}
			tc.in.SignalsUnknown = true
			if dec := DefaultEgressIsolationPolicy().Evaluate(tc.in); dec.Action != tc.unknown || dec.Protected || dec.AllowIPBan {
				t.Fatalf("unknown signals: %+v, want %s without protection or IP ban", dec, tc.unknown)
			}
		})
	}
}
