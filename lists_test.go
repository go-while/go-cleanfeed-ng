package cleanfeed

import "testing"

func TestListWithByteOrderMark(t *testing.T) {
	cfg, err := ApplyLists(DefaultConfig(), map[string]string{"bad_subject": "\ufeffoffer\r\n", "bad_hosts": "\ufeff# comment\nspam.example\n"})
	if err != nil {
		t.Fatal(err)
	}
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		a    Article
		want Code
	}{{Article{Subject: "offer"}, BadSubject}, {Article{PostingHost: "spam.example"}, BadHost}} {
		if got := f.Check(test.a); got.Reject != test.want {
			t.Errorf("got %+v, want %q", got, test.want)
		}
	}
}
