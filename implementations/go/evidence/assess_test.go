package evidence

import (
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"testing"
)

func observation(revision string) Observation {
	funder := "buyer"
	return Observation{
		Subject:  FindingSubject{Issuer: "service", Role: "service", Capability: "c", Release: "v1", Basis: "basis"},
		Observer: "observer", Scope: "scope", Series: "KNC-GENESIS", Authority: "authority", Operation: "operation", Unit: "unit",
		Revision: revision, Observed: 1, Mature: 2, Expires: 100, Outcome: "useful", Independent: true,
		Funding: "independent_knc", Funder: &funder, Net: "30", Final: true,
	}
}

func assessObservations(t *testing.T, now uint64, rows ...Observation) Assessment {
	t.Helper()
	raw, err := wire.Canon(assessmentInput{Observer: "observer", Scope: "scope", Now: now, Rows: rows})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Assess(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d assessments", len(got))
	}
	return got[0]
}

func TestAssessMaturityDoesNotHideWork(t *testing.T) {
	r := observation("rev-1")
	early := assessObservations(t, 1, r)
	if early.Useful != 1 || early.Funders != 0 || early.Net != "0" {
		t.Fatalf("immature payment changed utility: %#v", early)
	}
	mature := assessObservations(t, 2, r)
	if mature.Useful != 1 || mature.Funders != 1 || mature.Net != "30" {
		t.Fatalf("mature support: %#v", mature)
	}
}

func TestAssessOutcomeAndPaymentAreSeparate(t *testing.T) {
	r := observation("rev-1")
	r.Outcome = "adverse"
	got := assessObservations(t, 2, r)
	if got.Adverse != 1 || got.Useful != 0 || got.Funders != 0 || got.Net != "0" {
		t.Fatalf("adverse row produced paid support: %#v", got)
	}
	r = observation("rev-1")
	r.PaymentDisputed = true
	got = assessObservations(t, 2, r)
	if got.Useful != 1 || got.Funders != 0 || got.Net != "0" {
		t.Fatalf("payment dispute changed utility: %#v", got)
	}
	r.Disputed = true
	got = assessObservations(t, 2, r)
	if got.Unknown != 1 || got.Useful != 0 {
		t.Fatalf("result dispute: %#v", got)
	}
	r = observation("rev-1")
	got = assessObservations(t, 100, r)
	if got.Expired != 1 || got.Funders != 0 {
		t.Fatalf("expiry: %#v", got)
	}
}

func TestAssessCorrectionAndBrokenChain(t *testing.T) {
	first := observation("rev-1")
	correction := observation("rev-2")
	correction.Corrects = new("rev-1")
	correction.Outcome = "adverse"
	correction.Net = "0"
	got := assessObservations(t, 2, first, correction)
	if got.Adverse != 1 || got.Useful != 0 || got.Unknown != 0 || got.Funders != 0 {
		t.Fatalf("correction did not replace its predecessor: %#v", got)
	}

	broken := observation("broken-2")
	broken.Corrects = new("missing")
	good := observation("good-1")
	good.Unit = "other-unit"
	got = assessObservations(t, 2, broken, good)
	if got.Unknown != 1 || got.Useful != 1 || got.Funders != 1 || got.Net != "30" {
		t.Fatalf("broken chain affected another unit: %#v", got)
	}
}

func TestAssessMultipleFeesWithholdSupport(t *testing.T) {
	first := observation("rev-1")
	second := observation("rev-1")
	second.Subject.Issuer = "adapter"
	second.Subject.Role = "adapter"
	second.Subject.Basis = "other-basis"
	raw, err := wire.Canon(assessmentInput{Observer: "observer", Scope: "scope", Now: 2, Rows: []Observation{first, second}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Assess(raw)
	if err != nil || len(got) != 2 {
		t.Fatal(got, err)
	}
	for _, assessment := range got {
		if assessment.Useful != 1 || assessment.Funders != 0 || assessment.Net != "0" {
			t.Errorf("two fees produced support: %#v", assessment)
		}
	}
}

func TestAssessExactLargeTotal(t *testing.T) {
	first := observation("rev-1")
	first.Net = "9007199254740991"
	second := observation("rev-1")
	second.Unit = "other-unit"
	second.Net = "9007199254740991"
	got := assessObservations(t, 2, first, second)
	if got.Useful != 2 || got.Net != "18014398509481982" || got.Funders != 1 {
		t.Fatalf("exact sum: %#v", got)
	}
	second.Net = "9007199254740992"
	raw, err := wire.Canon(assessmentInput{Observer: "observer", Scope: "scope", Now: 2, Rows: []Observation{first, second}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Assess(raw); err == nil {
		t.Fatal("accepted a row above the safe integer limit")
	}
}

func TestAssessIncompleteEconomicUnit(t *testing.T) {
	r := observation("rev-1")
	r.Authority = ""
	raw, err := wire.Canon(assessmentInput{Observer: "observer", Scope: "scope", Now: 2, Rows: []Observation{r}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Assess(raw); err == nil {
		t.Fatal("accepted an empty economic-unit member")
	}
}
