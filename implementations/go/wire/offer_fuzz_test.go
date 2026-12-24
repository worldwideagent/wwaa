package wire

import "testing"

func FuzzParseRecord(f *testing.F) {
	signed, err := Sign(sample(), Seed(make([]byte, 32)))
	if err != nil {
		f.Fatal(err)
	}
	withdrawal, err := Sign(Withdrawal{Header: sample().Header, Withdrawn: true}, Seed(make([]byte, 32)))
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{
		string(signed), string(withdrawal), "", "null", "{}", "[]", `{"profile":`,
		`{"profile":"WWAP-SERVICE/0.1","signature":""}`,
		`{"a":1,"a":2}`, `{"a":1} trailing`, string([]byte{'{', '"', 'a', '"', ':', '"', 0xff, '"', '}'}),
		`{"profile":"WWAP-SERVICE/0.2","issuer":"i","role":"service","capability":"c","audience":"a","sequence":2,"signature":"s"}`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		r, err := Parse([]byte(input))
		if err != nil {
			return
		}
		if len(r.Body) == 0 || len(r.Message()) <= len(r.Profile)+1 {
			t.Fatalf("accepted record has no signing input: %#v", r)
		}
		if _, err := Canonical(r.Original); err != nil {
			t.Fatalf("accepted non-canonicalizable record: %v", err)
		}
	})
}
