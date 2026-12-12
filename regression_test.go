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
		{"HTML filename", "multipart/mixed; boundary=part", "--part\nContent-Type: text/plain\nContent-Disposition: attachment; filename=\"memo.HTML\"\n\ntext\n--part--\n", HTMLAttachment},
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

// Behaviour of Cleanfeed-ng 2026.12.6-gw for the rules this package implements.
func TestCleanfeed2026126Behaviour(t *testing.T) {
	cfg := DefaultConfig()
	cfg.BadPaths = []string{"bad.peer"}
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	signed := "--part\nContent-Type: text/plain\n\nSigned text.\n" +
		"--part\nContent-Type: application/pgp-signature\n\nsignature\n--part--\n"
	shar := "--list\nContent-Type: text/plain; charset=us-ascii\n\nThe port is attached.\n" +
		"--list\nContent-Type: application/octet-stream; name=\"port.shar\"\nContent-Transfer-Encoding: 7bit\n" +
		"Content-Disposition: attachment; filename=\"port.shar\"\n\n# This is a shell archive.\n--list--\n"
	for _, test := range []struct {
		name string
		a    Article
		want Code
	}{
		{"checkgroups control message", Article{Control: "checkgroups", ContentType: "application/news-checkgroups",
			Body: "example.misc\tAn example group.\n"}, ""},
		{"checkgroups type without Control", Article{ContentType: "application/news-checkgroups",
			Body: "example.misc\tAn example group.\n"}, BinaryMIME},
		{"control message with bad Path", Article{Control: "cancel <a@example.invalid>", Path: "ok!bad.peer!not-for-mail"}, BadPath},
		{"shar attachment as octet-stream", Article{ContentType: "multipart/mixed; boundary=list", Body: shar}, BinaryMIME},
		{"top-level attachment without filename", Article{Disposition: "attachment", TransferEncoding: " base64", Body: "YWJjZA==\n"}, BinaryMIME},
		{"attachment part without filename", Article{ContentType: "multipart/mixed; boundary=part",
			Body: "--part\nContent-Disposition: attachment\nContent-Transfer-Encoding: base64\n\nYWJjZA==\n--part--\n"}, BinaryMIME},
		{"signed with unquoted protocol and comment", Article{ContentType: "multipart/signed; protocol=application/pgp-signature; boundary=part (c)",
			Body: signed}, ""},
		{"signed with boundary given twice", Article{ContentType: `multipart/signed; protocol="application/pgp-signature"; boundary=part; boundary=other`,
			Body: signed}, BinaryMIME},
		{"signed with boundary after comment", Article{ContentType: `multipart/signed; protocol="application/pgp-signature"; (c)boundary=part`,
			Body: signed}, BinaryMIME},
		{"signed with RFC 2231 protocol", Article{ContentType: `multipart/signed; protocol*=us-ascii''application%2Fpgp-signature; boundary=part`,
			Body: signed}, BinaryMIME},
		{"HTML behind RFC 2231 boundary", Article{ContentType: `multipart/alternative; boundary*=''part`,
			Body: "--part\nContent-Type: text/html\n\n<p>text</p>\n--part--\n"}, HTMLPart},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.a.Newsgroups = "comp.misc"
			if got := f.Check(test.a); got.Reject != test.want {
				t.Fatalf("got %+v, want %q", got, test.want)
			}
		})
	}
}
