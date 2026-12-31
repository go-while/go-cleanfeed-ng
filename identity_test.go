package cleanfeed

import "testing"

func TestInjectionInfoWithComment(t *testing.T) {
	cfg := DefaultConfig()
	cfg.BadHosts = []string{"192.0.2.1"}
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a := Article{InjectionInfo: `news.example; posting-host="192.0.2.1" (x); posting-account="me"`}
	if got := f.Check(a); got.Reject != BadHost {
		t.Errorf("got %+v", got)
	}
	if injector, host, account := postingIdentity(a); injector != "news.example" || host != "192.0.2.1" || account != "me" {
		t.Errorf("got %q %q %q", injector, host, account)
	}
}
