package evidence

import (
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"strings"
	"testing"
)

var rowDigest = "sha256:" + strings.Repeat("a", 64)

func TestOrdinaryCorrectsNameIsLocalToUnitAndRole(t *testing.T) {
	t.Run("another unit uses the name", func(t *testing.T) {
		owner := payment("owner-unit", "owner", "buyer", "shared")
		citing := payment("citing-unit", "citing", "buyer", "cite")
		citing.Corrects = strptr("shared")
		got := assessAll(t, 2, owner, citing)
		expectPaid(t, subject(t, got, "owner", "service"), "30")
		expectUnknown(t, subject(t, got, "citing", "service"))
	})
	t.Run("another role uses the name", func(t *testing.T) {
		service := observation("shared")
		adapter := adapterRow("cite", "30")
		adapter.Corrects = strptr("shared")
		got := assessAll(t, 2, service, adapter)
		expectUsefulUnpaid(t, subject(t, got, "service", "service"))
		expectUnknown(t, subject(t, got, "adapter", "adapter"))
	})
}

func TestCrossHistoryDigestHasNoReversal(t *testing.T) {
	owner := payment("owner-unit", "owner", "buyer", rowDigest)
	citing := payment("citing-unit", "citing", "buyer", "cite")
	citing.Corrects = strptr(rowDigest)
	later := payment("citing-unit", "citing", "buyer", "later")
	later.Net = "0"
	got := assessAll(t, 3, owner, citing, later)
	expectUnknown(t, subject(t, got, "owner", "service"))
	expectUnknown(t, subject(t, got, "citing", "service"))
}

func TestFullyExpiredBrokenHistoryDoesNotCloseACircle(t *testing.T) {
	first := payment("return-unit", "party-b", "party-a", "old-a")
	second := payment("return-unit", "party-b", "party-x", "old-b")
	first.Expires = 5
	second.Expires = 5
	expectPaid(t, cleanSide(t, 5, first, second), "30")
}

func TestNetRequiresExactDecimalText(t *testing.T) {
	for _, valid := range []string{"0", "10", "9007199254740991"} {
		row := observation("rev-" + valid)
		row.Net = valid
		got := assessObservations(t, 2, row)
		if got.Useful != 1 || got.Net != map[string]string{"0": "0", "10": "10", "9007199254740991": "9007199254740991"}[valid] {
			t.Fatalf("valid net %q: %#v", valid, got)
		}
	}
	for _, invalid := range []string{"", "00", "01", "+1", "-1", " 1", "1 ", "1.0", "1e2", "9007199254740992"} {
		row := observation("rev-1")
		row.Net = invalid
		raw, err := wire.Canon(assessmentInput{Observer: "observer", Scope: "scope", Now: 2, Rows: []Observation{row}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Assess(raw); err == nil {
			t.Errorf("accepted net %q", invalid)
		}
	}
}

func TestNetMustBeJSONText(t *testing.T) {
	row := observation("rev-1")
	raw, err := wire.Canon(assessmentInput{Observer: "observer", Scope: "scope", Now: 2, Rows: []Observation{row}})
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(raw), `"net":"30"`, `"net":30`, 1)
	if changed == string(raw) {
		t.Fatal("net was not replaced")
	}
	if _, err := Assess([]byte(changed)); err == nil {
		t.Fatal("accepted numeric net")
	}
}
