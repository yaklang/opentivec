package train_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/yaklang/opentivec/telemetry"
	"github.com/yaklang/opentivec/train"
)

var calibrationStart = time.Date(2026, 12, 14, 4, 0, 0, 0, time.UTC)

func calibrationFinger(device, network string, at time.Duration, overrides map[string]string) telemetry.Event {
	return telemetry.Event{
		Kind: telemetry.KindFinger, Time: calibrationStart.Add(at), Owner: "example.com",
		Finger: &telemetry.FingerEvent{
			DeviceDigest: device, TokenDigest: device, Source: "cookie",
			NetworkDigest: network, Features: makeTestFP(device, overrides),
		},
	}
}

func TestCalibrationCountsOnlyReturningDevices(t *testing.T) {
	const day = 24 * time.Hour
	issuedEarlier := calibrationFinger("d", "", 0, nil)
	issuedEarlier.Finger.FirstSeen = calibrationStart.Add(-day)
	untimed := calibrationFinger("d", "", 0, nil)
	untimed.Time = time.Time{}

	for _, tc := range []struct {
		name       string
		events     []telemetry.Event
		obs, pairs int
	}{
		{"first day only", []telemetry.Event{
			calibrationFinger("d", "", 0, nil), calibrationFinger("d", "", day-time.Second, nil),
		}, 0, 0},
		{"one return", []telemetry.Event{
			calibrationFinger("d", "", 0, nil), calibrationFinger("d", "", day, nil),
		}, 1, 0},
		{"two returns", []telemetry.Event{
			calibrationFinger("d", "", 0, nil), calibrationFinger("d", "", day, nil), calibrationFinger("d", "", 2*day, nil),
		}, 2, 1},
		{"first visit outside the log", []telemetry.Event{issuedEarlier}, 1, 0},
		{"unknown time", []telemetry.Event{untimed, calibrationFinger("d", "", 0, nil)}, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ds := train.BuildDataset(tc.events, train.DatasetOptions{MinDeviceAge: day})
			fit, holdout := train.SplitDatasetByEntity(ds, 0.25, 42)
			if len(ds.Observations) != tc.obs || len(ds.StabilityPairs) != tc.pairs {
				t.Errorf("got %d observations and %d pairs, want %d and %d", len(ds.Observations), len(ds.StabilityPairs), tc.obs, tc.pairs)
			}
			if obs, pairs := len(fit.Observations)+len(holdout.Observations), len(fit.StabilityPairs)+len(holdout.StabilityPairs); obs != tc.obs || pairs != tc.pairs {
				t.Errorf("after split got %d observations and %d pairs, want %d and %d", obs, pairs, tc.obs, tc.pairs)
			}
			if want := len(tc.events) - 1; ds.WeakPositives != want {
				t.Errorf("weak positives = %d, want %d", ds.WeakPositives, want)
			}
		})
	}
}

func TestCalibrationLimitsEachNetwork(t *testing.T) {
	const limit = 3
	var events []telemetry.Event
	for i := range 10 {
		for day := range 3 {
			at := time.Duration(day) * 24 * time.Hour
			events = append(events,
				calibrationFinger(fmt.Sprintf("a-%d", i), "net", at, nil),
				calibrationFinger(fmt.Sprintf("b-%d", i), "", at, nil),
			)
		}
	}
	ds := train.BuildDataset(events, train.DatasetOptions{MinDeviceAge: 24 * time.Hour, MaxObservationsPerNetwork: limit})
	// The ten devices without a network digest contribute two observations and one pair each.
	if got, want := len(ds.Observations), 20+limit; got != want {
		t.Errorf("observations = %d, want %d", got, want)
	}
	if got, want := len(ds.StabilityPairs), 10+limit; got != want {
		t.Errorf("stability pairs = %d, want %d", got, want)
	}
	fit, _ := train.SplitDatasetByEntity(ds, 0, 42)
	if len(fit.Observations) != len(ds.Observations) || len(fit.StabilityPairs) != len(ds.StabilityPairs) {
		t.Errorf("split kept %d observations and %d pairs, want %d and %d",
			len(fit.Observations), len(fit.StabilityPairs), len(ds.Observations), len(ds.StabilityPairs))
	}
}
