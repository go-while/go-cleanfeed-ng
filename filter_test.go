package cleanfeed

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTextPolicy(t *testing.T) {
	cfg := DefaultConfig()
	cfg.BadPaths = []string{"bad.peer"}
	cfg.BadHosts = []string{"blocked.invalid"}
	cfg.BadFrom = []string{"^negative"}
	cfg.BadBody = []string{"blocked-text"}
	cfg.BadURL = []string{`://example\.invalid/bad`}
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	signed := Article{
		MessageID: "<signed@example.invalid>", Newsgroups: "comp.test",
		ContentType: "multipart/signed; boundary=part; protocol=\"application/pgp-signature\"",
		Body: "--part\r\nContent-Type: text/plain\r\n\r\nSigned text.\r\n" +
			"--part\r\nContent-Type: application/pgp-signature\r\n\r\nsignature\r\n--part--\r\n",
	}
	mixed := signed
	mixed.ContentType = "multipart/mixed; boundary=part"
	cases := []struct {
		name string
		a    Article
		want Decision
	}{
		{"ordinary", Article{Newsgroups: "comp.test", Path: "a!!b!not-for-mail", Body: "A text post."}, Decision{}},
		{"bad Path", Article{Path: "ok!bad.peer!not-for-mail"}, Decision{Reject: BadPath}},
		{"bad From", Article{From: "NEGATIVE@example.invalid"}, Decision{Reject: BadFrom}},
		{"bad host", Article{InjectionInfo: `good.invalid; posting-host="blocked.invalid"`}, Decision{Reject: BadHost}},
		{"mixed destinations", Article{Newsgroups: "linux.example,comp.test", From: "negative"}, Decision{Reject: BadFrom}},
		{"excluded", Article{Newsgroups: "linux.example,mailing.example", From: "negative"}, Decision{}},
		{"excluded only in Newsgroups", Article{Newsgroups: "linux.example", FollowupTo: "comp.test", From: "negative"}, Decision{Reject: BadFrom}},
		{"Followup-To", Article{Newsgroups: "comp.test", FollowupTo: strings.Repeat("comp.group,", 14) + "alt.group"}, Decision{Reject: Crosspost}},
		{"folded base64 text", Article{ContentType: "text/plain", TransferEncoding: "base64", Body: base64.StdEncoding.EncodeToString([]byte("BlOcKeD-TeXt"))}, Decision{Reject: BadBody}},
		{"whole URL", Article{Body: "Try https://example.invalid/bad now"}, Decision{Reject: BadURL}},
		{"plain URL text", Article{Body: "example.invalid/bad without URL scheme"}, Decision{}},
		{"bad Path structure", Article{Path: "a!!!b"}, Decision{Audit: PathEmpty}},
		{"PGP signature", signed, Decision{}},
		{"mismatched signature", mixed, Decision{Reject: BinaryMIME}},
		{"yEnc split windows", Article{Body: "=ybegin size=3 name=a.bin\n" + strings.Repeat("text\n", 70000) + "=yend size=3\n"}, Decision{Reject: BinaryYEnc}},
		{"example legacy binary group", Article{Newsgroups: "comp.binaries.example", ContentType: "application/octet-stream"}, Decision{}},
		{"plain forward", Article{ContentType: "message/rfc822", TransferEncoding: "7bit", Disposition: `inline; filename="forwarded.eml"`}, Decision{}},
		{"HTML allowed group", Article{Newsgroups: "microsoft.public.example", ContentType: "text/html"}, Decision{}},
		{"normal uuencode", Article{Body: "begin 644 a.txt\nthis is a uuencoded header\nend"}, Decision{Reject: BinaryUU}},
		{"binary group", Article{Newsgroups: "alt.binaries.example", ContentType: "application/octet-stream"}, Decision{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := f.Check(tc.a); got != tc.want {
				t.Fatalf("decision = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestRepeatsCountUniqueMessagesAndStayBounded(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RepeatEntries = 8
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a := Article{MessageID: "<first@example.invalid>", Newsgroups: "comp.test", Body: "The same test body."}
	for range 20 {
		if result := f.Check(a); result != (Decision{}) {
			t.Fatalf("a second copy of the same Message-ID counted: %+v", result)
		}
	}
	for i := 2; i <= 6; i++ {
		a.MessageID = fmt.Sprintf("<%d@example.invalid>", i)
		result := f.Check(a)
		if result.Reject != "" || (result.Audit == RepeatBody) != (i == 6) {
			t.Fatalf("copy %d got %+v", i, result)
		}
	}
	for i := range 100 {
		a.MessageID = fmt.Sprintf("<new-%d@example.invalid>", i)
		a.Body = a.MessageID
		f.Check(a)
	}
	for _, table := range []*recent{&f.repeats.body, &f.repeats.phn, &f.repeats.seenBody, &f.repeats.seenPHN} {
		if len(table.lookup) > cfg.RepeatEntries || len(table.slots) != cfg.RepeatEntries {
			t.Fatalf("repeat table exceeds its configured capacity")
		}
	}
}

func TestLoadListsReportsFileAndLine(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "bad_subject")
	if err := os.WriteFile(name, []byte("# comment\naccepted\n(?<=not-supported)\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLists(DefaultConfig(), dir); err == nil || !strings.Contains(err.Error(), name+":3:") {
		t.Fatalf("want file and line for an unsupported rule, got %v", err)
	}
}

func TestRegexListsPreserveSpacesAndHash(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bad_subject"),
		[]byte("# comment\n^Exclusive campaign #[0-9]{4}$\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadLists(DefaultConfig(), dir)
	if err != nil {
		t.Fatal(err)
	}
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Check(Article{Subject: "Annual campaign report"}); got.Reject != "" {
		t.Fatalf("ordinary subject: %+v", got)
	}
	if got := f.Check(Article{Subject: "Exclusive campaign #2026"}); got.Reject != BadSubject {
		t.Fatalf("listed subject: %+v", got)
	}
}

func BenchmarkTextFeed(b *testing.B) {
	const corpusSize = 32768
	corpus := make([]Article, corpusSize)
	for i := range corpus {
		corpus[i] = Article{
			MessageID: fmt.Sprintf("<%d@poster.example>", i),
			From:      "Reader <reader@example.com>", Subject: "Re: configuring a text feed",
			Newsgroups: "comp.misc", Path: "relay.example!poster.example!not-for-mail",
			ContentType: "text/plain; charset=utf-8",
			Body:        fmt.Sprintf("I tried the suggested configuration on test system %d.\nIt also works after restarting the reader.\n\nThanks for the pointer.\n", i),
		}
	}
	cfg := DefaultConfig()
	cfg.BadSubject = []string{"^unsolicited offer$"}
	cfg.BadBody = []string{"an unwanted phrase"}
	cfg.BadURL = []string{`://blocked\.invalid/`}
	f, err := New(cfg)
	if err != nil {
		b.Fatal(err)
	}
	i := 0
	b.ReportAllocs()
	for b.Loop() {
		if d := f.Check(corpus[i]); d.Reject != "" {
			b.Fatal(d)
		}
		i = (i + 1) % corpusSize
	}
}

func TestConfigurableDetectors(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SkipPathAudit = true
	cfg.Thresholds.RawBase64Lines = 1
	cfg.Thresholds.RepeatBody = 1
	cfg.Thresholds.RepeatPoster = 0
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Thresholds.RawBase64Lines = 0 // New snapshots the configuration.
	if d := f.Check(Article{Path: "relay!!!not-for-mail"}); d.Audit != "" {
		t.Fatalf("disabled Path audit: %+v", d)
	}
	a := Article{Newsgroups: "comp.test", Body: strings.Repeat("M"+strings.Repeat("b", 74)+"=\n", 2)}
	if d := f.Check(a); d.Reject != Binary64 {
		t.Fatalf("configured Base64 threshold: %+v", d)
	}
	a = Article{MessageID: "<one@example.invalid>", Body: "same body text"}
	f.Check(a)
	a.MessageID = "<two@example.invalid>"
	if d := f.Check(a); d.Audit != RepeatBody || d.Reject != "" {
		t.Fatalf("configured repeat threshold: %+v", d)
	}
}
