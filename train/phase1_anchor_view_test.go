package train_test

import (
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/telemetry"
	"github.com/yaklang/opentivec/train"
)

func TestRecoverEventAnchorViewExcludedFromHardNegatives(t *testing.T) {
	ts := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	fCand := fingerprint.Features{"gl": "a", "cv": "b", "au": "c"}
	fCurr := fingerprint.Features{"gl": "a", "cv": "x", "au": "c"}

	events := []telemetry.Event{
		{
			ID:    "rec-anchor",
			Kind:  telemetry.KindRecover,
			Time:  ts,
			Owner: "example.com",
			Recover: &telemetry.RecoverEvent{
				DeviceDigest: "dev1",
				TokenDigest:  "tok-rec",
				Candidate:    fCand,
				Current:      fCurr,
				View:         opentivec.RecoverViewAnchor,
			},
		},
		{
			ID:    "finger-prob-1",
			Kind:  telemetry.KindFinger,
			Time:  ts.Add(time.Minute),
			Owner: "example.com",
			Finger: &telemetry.FingerEvent{
				DeviceDigest: "dev1",
				TokenDigest:  "tok-rec",
				Source:       "cookie",
				Features:     fCurr,
			},
		},
		{
			ID:    "finger-prob-2",
			Kind:  telemetry.KindFinger,
			Time:  ts.Add(2 * time.Minute),
			Owner: "example.com",
			Finger: &telemetry.FingerEvent{
				DeviceDigest: "dev1",
				TokenDigest:  "tok-rec",
				Source:       "cookie",
				Features:     fCurr,
			},
		},
		{
			ID:    "split-anchor",
			Kind:  telemetry.KindTwinSplit,
			Time:  ts.Add(3 * time.Minute),
			Owner: "example.com",
			TwinSplit: &telemetry.TwinSplitEvent{
				OldDeviceDigest: "dev1",
				OldTokenDigest:  "tok-rec",
				NewDeviceDigest: "dev2",
				NewTokenDigest:  "tok-new",
			},
		},
	}

	ds := train.BuildDataset(events, train.DatasetOptions{})
	if ds.HardNegatives != 0 {
		t.Fatalf("anchor-view recovery must not emit hard negatives, got %d", ds.HardNegatives)
	}
	if ds.AmbiguousRecovers != 1 {
		t.Fatalf("expected anchor-view recovery counted as ambiguous/excluded, got %d", ds.AmbiguousRecovers)
	}
	if len(ds.Samples) != 0 || len(ds.Observations) != 0 {
		t.Fatalf("expected 0 samples and 0 clean observations, got samples=%d obs=%d", len(ds.Samples), len(ds.Observations))
	}
}
