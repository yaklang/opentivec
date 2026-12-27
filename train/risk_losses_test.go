package train_test

import (
	"encoding/json"
	"testing"

	"github.com/yaklang/opentivec/train"
)

func TestRiskLinkLossesDecodingBoundsTableSize(t *testing.T) {
	const limit = 1 << 20
	const slot = `,"s":[{"i":1048579,"o":"site","h":1048579,"f":1,"u":2}]}`

	var losses train.RiskLinkLosses
	if err := json.Unmarshal([]byte(`{"n":1048580`+slot), &losses); err == nil {
		t.Fatalf("table size above the limit accepted: %d slots", len(losses))
	}

	// A table of a multiple of the limit folds without losing any slot.
	if err := json.Unmarshal([]byte(`{"n":2097152`+slot), &losses); err != nil {
		t.Fatal(err)
	}
	if len(losses) != limit || losses[3].Owner != "site" || losses[3].Hash != limit+3 {
		t.Fatalf("got %d slots, slot 3 = %+v", len(losses), losses[3])
	}
	if restored := losses.Resize(2 * limit); restored[limit+3] != losses[3] {
		t.Fatalf("slot not restored at its original index: %+v", restored[limit+3])
	}

	if err := json.Unmarshal([]byte(`{"n":1048576,"s":[{"i":1048575,"o":"site","h":1048575,"f":1,"u":2}]}`), &losses); err != nil {
		t.Fatal(err)
	}
	if len(losses) != limit || losses[limit-1].Owner != "site" {
		t.Fatalf("table at the limit changed: %d slots", len(losses))
	}
}
