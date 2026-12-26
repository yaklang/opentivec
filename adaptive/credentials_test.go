package adaptive

import (
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/yaklang/opentivec/telemetry"
)

func TestKnownCredentialsAreBounded(t *testing.T) {
	const limit = 16
	at := time.Unix(1_800_000_000, 0)
	newWindow := func(limit int) *rollingWindow {
		w := newRollingWindow(normalizeConfig(nil, Config{}))
		w.maxCredentials = limit
		return w
	}
	ingest := func(w *rollingWindow, i int) {
		token := fmt.Sprintf("token-%03d", i)
		for j, ev := range []telemetry.Event{
			{Kind: telemetry.KindRecover, Recover: &telemetry.RecoverEvent{DeviceDigest: "a", TokenDigest: token}},
			{Kind: telemetry.KindFinger, Finger: &telemetry.FingerEvent{DeviceDigest: "b", TokenDigest: token, Source: "recover"}},
			{Kind: telemetry.KindTwinSplit, TwinSplit: &telemetry.TwinSplitEvent{OldDeviceDigest: "a", OldTokenDigest: token}},
		} {
			ev.Owner, ev.Time = "example.com", at.Add(time.Duration(i)*time.Second)
			w.ingest(ev, fmt.Sprintf("%d-%d", i, j))
		}
	}

	live, unbounded := newWindow(limit), newWindow(1<<20)
	for i := range 5 * limit {
		ingest(live, i)
		ingest(unbounded, i)
		if len(live.knownRecovered) > limit || len(live.knownSplit) > limit {
			t.Fatalf("after %d credentials: recovered=%d split=%d, want at most %d", i+1, len(live.knownRecovered), len(live.knownSplit), limit)
		}
		latest := windowCredKey("example.com", "a", fmt.Sprintf("token-%03d", i))
		if _, ok := live.knownRecovered[latest]; !ok {
			t.Fatalf("latest recovery %d was dropped", i)
		}
		if _, ok := live.knownSplit[latest]; !ok {
			t.Fatalf("latest split %d was dropped", i)
		}
	}

	restored := newWindow(limit)
	restored.restore(live.snapshot())
	for i := 5 * limit; i < 7*limit; i++ {
		ingest(live, i)
		ingest(restored, i)
	}
	if !maps.Equal(live.knownRecovered, restored.knownRecovered) || !maps.Equal(live.knownSplit, restored.knownSplit) {
		t.Error("a restart changed which credentials are kept")
	}

	// A checkpoint written without a limit is trimmed to the latest credentials.
	restored.restore(unbounded.snapshot())
	latest := windowCredKey("example.com", "a", fmt.Sprintf("token-%03d", 5*limit-1))
	if n := len(restored.knownRecovered); n == 0 || n > limit || restored.knownRecovered[latest].IsZero() {
		t.Errorf("restored %d recoveries, want the latest %d at most", n, limit)
	}
	if n := len(restored.knownSplit); n == 0 || n > limit || restored.knownSplit[latest].IsZero() {
		t.Errorf("restored %d splits, want the latest %d at most", n, limit)
	}
}
