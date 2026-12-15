package web_test

import (
	"bytes"
	"testing"

	collectweb "github.com/yaklang/opentivec/collect/web"
	"github.com/yaklang/opentivec/web"
)

func TestShimForwardsCollectorAsset(t *testing.T) {
	if web.ReportEndpointPlaceholder != collectweb.ReportEndpointPlaceholder {
		t.Fatal("placeholder diverged from collect/web")
	}
	if len(web.CollectorJS) == 0 || !bytes.Equal(web.CollectorJS, collectweb.CollectorJS) {
		t.Fatal("CollectorJS diverged from collect/web")
	}
}
