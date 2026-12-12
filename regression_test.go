package cleanfeed

import (
	"fmt"
	"strings"
	"testing"
)

func TestMIMEForwardedAndLateParts(t *testing.T) {
	f, err := New(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	part := "--part\nContent-Type: application/octet-stream\n\nYWJjZA==\n--part--\n"
	longText := "--part\nContent-Type: text/plain\n\n" +
		strings.Repeat("ordinary text line\n", 16000)
	for _, test := range []struct {
		name, media, body string
		want              Code
	}{
		{"forwarded binary", "message/rfc822", "Content-Type: multipart/mixed; boundary=part\n\n" + part, BinaryMIME},
		{"late binary", "multipart/mixed; boundary=part", longText + part, BinaryMIME},
		{"late quoted header", "multipart/mixed; boundary=part", longText + "Content-Type: application/octet-stream\n\nquoted text\n--part--\n", ""},
		{"late epilogue is not a part", "multipart/mixed; boundary=part", longText + "--part--\n" + part, ""},
		{"HTML filename", "multipart/mixed; boundary=part", "--part\nContent-Type: text/plain\nContent-Disposition: attachment; filename=\"memo.HTML\"\n\ntext\n--part--\n", HTMLPart},
		{"signed text with long first part", "multipart/signed; boundary=part; protocol=\"application/pgp-signature\"",
			longText + "--part\nContent-Type: application/pgp-signature\n\nshort detached signature\n--part--\n", ""},
		{"signed text after long preamble", "multipart/signed; boundary=part; protocol=\"application/pgp-signature\"",
			strings.Repeat("ordinary preamble\n", 16000) + "--part\nContent-Type: text/plain\n\n" +
				strings.Repeat("ordinary text line\n", 1200) + "--part\nContent-Type: application/pgp-signature\n\nsignature\n--part--\n", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			a := Article{Newsgroups: "comp.misc", ContentType: test.media, Body: test.body}
			if got := f.Check(a); got.Reject != test.want {
				t.Fatalf("got %+v, want %q", got, test.want)
			}
		})
	}
}

func TestIdenticalOfferWithOneSlotPerDetector(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Thresholds = &Thresholds{RepeatPoster: 1, RepeatBody: 1}
	cfg.RejectRepeats = true
	cfg.RepeatEntries = 1
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a := Article{MessageID: "<one@example.invalid>", Newsgroups: "comp.misc", Body: "an ordinary text article",
		InjectionInfo: "relay.example; posting-account=first"}
	for range 4 {
		if got := f.Check(a); got != (Decision{}) {
			t.Fatalf("identical offer: %+v", got)
		}
	}
}

func TestPHNCorrectedRetry(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Thresholds = &Thresholds{RepeatPoster: 1, RepeatBody: 2}
	cfg.RejectRepeats = true
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a := Article{MessageID: "<one@example.invalid>", Newsgroups: "comp.misc", Body: "an ordinary text article",
		InjectionInfo: "relay.example; posting-account=first"}
	if got := f.Check(a); got.Reject != "" {
		t.Fatalf("first article: %+v", got)
	}
	a.MessageID = "<two@example.invalid>"
	if got := f.Check(a); got.Reject != RepeatPHN {
		t.Fatalf("second article: %+v", got)
	}
	a.InjectionInfo = "relay.example; posting-account=second"
	for range 2 {
		if got := f.Check(a); got.Reject != "" {
			t.Fatalf("corrected offer: %+v", got)
		}
	}
	a.MessageID = "<three@example.invalid>"
	if got := f.Check(a); got.Reject != RepeatBody {
		t.Fatalf("third unique body: %+v", got)
	}
}

func TestPHNHistoryKeepsRecentPoster(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Thresholds = &Thresholds{RepeatPoster: 1}
	cfg.RejectRepeats = true
	cfg.RepeatEntries = 3
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i, account := range []string{"active", "old", "another", "active", "new", "active", "old"} {
		a := Article{MessageID: fmt.Sprintf("<%d@example.invalid>", i), Newsgroups: "comp.misc",
			InjectionInfo: "relay.example; posting-account=" + account}
		want := Code("")
		if i == 3 || i == 5 {
			want = RepeatPHN
		}
		if got := f.Check(a); got.Reject != want {
			t.Fatalf("offer %d got %+v, want %q", i, got, want)
		}
	}
}
