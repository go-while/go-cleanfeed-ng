package cleanfeed

import (
	"strings"
	"testing"
	"time"
)

// Behaviour of the public Cleanfeed-ng integration branch at 1385eaf.
func TestCleanfeed20261218Behaviour(t *testing.T) {
	cfg := DefaultConfig()
	cfg.BadPaths = []string{"bad.peer"}
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	const armor = "-----BEGIN PGP SIGNATURE-----\n\niQEzBAEB\n=AbCd\n-----END PGP SIGNATURE-----\n"
	const key = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEZ\n=AbCd\n-----END PGP PUBLIC KEY BLOCK-----\n"
	mixed := func(parts ...string) Article {
		return Article{ContentType: "multipart/mixed; boundary=part", Body: "--part\n" + strings.Join(parts, "\n--part\n") + "\n--part--\n"}
	}
	filler := strings.Repeat("an ordinary line of text\n", 14000)
	for _, test := range []struct {
		name string
		a    Article
		want Code
	}{
		{"yEnc begin line alone", Article{Body: "=ybegin without attributes\n"}, BinaryYEnc},
		{"yEnc begin line after blanks", Article{Body: "text\r\n \t=ybegin line=128\r\n"}, BinaryYEnc},
		{"yEnc outside the scan windows", Article{Body: filler + "=ybegin line=128 size=3 name=a.bin\nabc\n" + filler}, BinaryYEnc},
		{"yEnc quoted", Article{Body: "> =ybegin line=128 size=3 name=a.bin\n"}, ""},
		{"yEnc in a sentence", Article{Body: "The line =ybegin starts a file.\n"}, ""},
		{"yEnc longer word", Article{Body: "=ybeginner line=128 size=3 name=a.bin\n"}, ""},
		{"yEnc end line alone", Article{Body: "=yend size=3\n"}, ""},
		{"yEnc labelled Base64 text", Article{ContentType: "text/plain", TransferEncoding: "base64",
			Body: "=ybegin line=128 size=3 name=a.bin\nabc\n=yend size=3\n"}, BinaryYEnc},
		{"uuencode labelled Base64 text", Article{ContentType: "text/plain", TransferEncoding: "base64",
			Body: "begin 644 a.bin\n#86)C\nend\n"}, BinaryUU},
		{"long Base64 text", Article{ContentType: "text/plain", TransferEncoding: "base64",
			Body: strings.Repeat(strings.Repeat("QUJD", 19)+"\n", 200)}, ""},

		{"armored signature in a forwarded mail", mixed("Content-Type: text/plain\n\ntext",
			"Content-Type: message/rfc822\n\nContent-Type: multipart/signed; boundary=in\n\n--in\n\ntext\n--in\nContent-Type: application/pgp-signature\n\n"+armor+"--in--"), ""},
		{"armored key", mixed("Content-Type: text/plain\n\ntext",
			"Content-Type: application/pgp-keys; name=key.asc\nContent-Disposition: attachment; filename=key.asc\n\n"+key), ""},
		{"Base64 key", mixed("Content-Type: application/pgp-keys\nContent-Transfer-Encoding:\n base64\n\n" + key), BinaryMIME},
		{"key type without armor", mixed("Content-Type: application/pgp-keys\n\nUEsDBA=="), BinaryMIME},
		{"attachment behind an RFC 2231 boundary", Article{ContentType: "multipart/mixed; boundary*=''part",
			Body: "--part\n\ntext\n--part\nContent-Transfer-Encoding: base64\nContent-Disposition: attachment\n\nYWJjZA==\n--part--\n"}, BinaryMIME},
		{"HTML file behind an RFC 2231 boundary", Article{ContentType: "multipart/mixed; boundary*=''part",
			Body: "--part\nContent-Type: text/plain\nContent-Disposition: attachment; filename=a.html\n\ntext\n--part--\n"}, HTMLAttachment},
		{"key behind an RFC 2231 boundary", Article{ContentType: "multipart/mixed; boundary*=''part",
			Body: "--part\nContent-Type: application/pgp-keys\n\n" + key + "--part--\n"}, ""},
		{"HTML file as signature part", Article{ContentType: "multipart/signed; boundary=part; protocol=application/pgp-signature",
			Body: "--part\n\ntext\n--part\nContent-Type: application/pgp-signature\nContent-Disposition: attachment; filename=a.html\n\n<p>\n--part--\n"}, HTMLAttachment},
		{"armor behind another type", mixed("Content-Type: application/zip\n\n" + armor), BinaryMIME},

		{"line without colon in a part header", mixed("Content-Type: text/plain\n\ntext",
			"Content-Disposition: attachment; filename=a.bin\n--x\nContent-Transfer-Encoding: base64\n\nYWJjZA=="), BinaryMIME},
		{"binary behind a malformed part", mixed("no header line\n\ntext", "Content-Type: application/zip\n\nUEsDBA=="), BinaryMIME},
		{"folded part fields", mixed("Content-Disposition:\n attachment;\n\tfilename=a.bin\nContent-Transfer-Encoding:\n base64\n\nYWJjZA=="), BinaryMIME},
		{"binary behind 70 text parts", mixed(strings.Repeat("Content-Type: text/plain\n\ntext\n--part\n", 70) + "Content-Type: application/zip\n\nUEsDBA=="), BinaryMIME},
		{"line of blanks in a part header", mixed("MIME-Version: 1.0\n \nContent-Type: application/zip\n\nUEsDBA=="), BinaryMIME},
		{"line of blanks before a part header", mixed(" \nContent-Type: application/zip\n\nUEsDBA=="), BinaryMIME},
		{"line of blanks in a folded field", mixed("Content-Type:\n\t\r\n text/html\n\n<p>"), HTMLPart},
		{"line of blanks in a forwarded header", mixed("Content-Type: message/rfc822\n\nSubject: x\n\t\nContent-Type: application/zip\n\nUEsDBA=="), BinaryMIME},
		{"line of blanks ends a nested header", mixed("Content-Type: multipart/mixed; boundary=in\n \n--in\nContent-Type: application/zip\n\nUEsDBA==\n--in--"), BinaryMIME},
		{"line of blanks ends a nested header, CRLF", mixed("Content-Type: multipart/alternative; boundary=in\r\n\t\r\n--in\r\nContent-Type: text/html\r\n\r\n<p>\r\n--in--"), HTMLPart},
		{"nested delimiter right behind the header", mixed("Content-Type: multipart/mixed; boundary=in\n--in\nContent-Type: application/zip\n\nUEsDBA==\n--in--"), BinaryMIME},
		{"line of blanks before a forwarded header", mixed("Content-Type: message/rfc822\n \nContent-Type: application/zip\n\nUEsDBA=="), BinaryMIME},
		{"line of blanks in a header, forward behind it", mixed("Content-Type: message/rfc822\n \nX: y\n\nContent-Type: application/zip\n\nUEsDBA=="), BinaryMIME},
		{"line of blanks in a forward with a nested part", mixed("Content-Type: message/rfc822\n\nContent-Type: multipart/mixed; boundary=in\n \n--in\nContent-Type: application/zip\n\nUEsDBA==\n--in--"), BinaryMIME},
		{"signature behind a line of blanks", Article{ContentType: "multipart/signed; boundary=part; protocol=application/pgp-signature",
			Body: "--part\n \ntext\n--part\nContent-Type: application/pgp-signature\n \n" + armor + "--part--\n"}, ""},
		{"text behind a line of blanks", mixed("Content-Type: text/plain\n \nhello\nworld: x\n\nmore"), ""},
		{"decoy field before an untrusted delimiter", Article{ContentType: "multipart/mixed; boundary*=''part",
			Body: "Content-Type: text/plain\n--part\nContent-Type: application/zip\n\nUEsDBA==\n--part--\n"}, BinaryMIME},
		{"decoy field at the end of a part", Article{ContentType: "multipart/mixed; boundary*=''part",
			Body: "--part\n\ntext\nContent-Type: text/plain;\n--part\nContent-Type: text/html\n\n<p>\n--part--\n"}, HTMLPart},
		{"media type with comment", mixed("Content-Type: image/jpeg (mine)\n\ndata"), BinaryMIME},
		{"top-level media type with comment", Article{ContentType: "image/jpeg (mine)", Body: "data"}, BinaryMIME},
		{"boundary with a leading blank", Article{ContentType: `multipart/mixed; boundary=" part"`,
			Body: "-- part\nContent-Type: application/zip\n\nUEsDBA==\n-- part--\n"}, BinaryMIME},
		{"quoted part header in text", mixed("Content-Type: text/plain\n\nHTTP/1.1 200 OK\nContent-Type: application/json\n\n{}"), ""},
		{"part header behind a longer boundary", Article{ContentType: "multipart/mixed; boundary=part",
			Body: "--part\n\ntext\n--partial\nContent-Type: application/zip\n\ntext\n--part--\n"}, ""},
		{"quoted part header in a plain post", Article{Body: "--x\nContent-Type: image/jpeg\nContent-Transfer-Encoding: base64\n\nabcd\n"}, ""},
		{"HTML patch attachment", mixed("Content-Type: text/plain\nContent-Disposition: attachment; filename=index.html.patch\n\ntext"), ""},
		{"folded HTML attachment", mixed("Content-Type: text/plain\nContent-Disposition: attachment;\n filename=index.html\n\ntext"), HTMLAttachment},

		{"folded Path entry", Article{Path: "relay.example!\r\n bad.peer !not-for-mail"}, BadPath},
		{"Path entry split by a fold", Article{Path: "relay.example!bad.\r\n peer!not-for-mail"}, BadPath},
		{"excluded with a private reply", Article{Newsgroups: "linux.example", FollowupTo: "poster", ContentType: "application/zip"}, ""},
		{"private reply elsewhere", Article{Newsgroups: "comp.misc", FollowupTo: "poster", ContentType: "application/zip"}, BinaryMIME},
		{"blank before the first group", Article{Newsgroups: " linux.example", ContentType: "application/zip"}, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.a.Newsgroups == "" {
				test.a.Newsgroups = "comp.misc"
			}
			if got := f.Check(test.a); got.Reject != test.want {
				t.Fatalf("got %+v, want %q", got, test.want)
			}
		})
	}
}

func TestEmptyAlternativesMatchNothing(t *testing.T) {
	cfg := DefaultConfig()
	cfg.BadSubject = []string{"first offer|", "|second offer", "|", "", `cost 5\|`, "third||offer", `a\||||b\\||c5`}
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for subject, want := range map[string]Code{
		"an ordinary subject": "", "": "", "First Offer": BadSubject, "second offer": BadSubject,
		"cost 5": "", "cost 5|": BadSubject, "the third": BadSubject, "a": "", "a|": BadSubject, `b\`: BadSubject,
	} {
		if got := f.Check(Article{Subject: subject}); got.Reject != want {
			t.Errorf("subject %q got %+v, want %q", subject, got, want)
		}
	}
	cfg.BadSubject = []string{"|"}
	if f, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	if got := f.Check(Article{Subject: "anything"}); got.Reject != "" {
		t.Errorf("a list of empty rules matched: %+v", got)
	}
}

// Hostile bodies of 1 MB must cost linear time. The limit is far above the
// few milliseconds they take, and far below quadratic behaviour.
func TestHostileBodiesStayLinear(t *testing.T) {
	f, err := New(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	const size = 1 << 20
	fill := func(s string) string { return strings.Repeat(s, size/len(s)) }
	for name, body := range map[string]string{
		"folded header":   "--part\nContent-Type: text/plain;\n" + fill(" a\n"),
		"delimiters":      fill("--part\n"),
		"near delimiters": fill("--partx\n"),
		"delimiter run":   fill("--part"),
		"yEnc mentions":   fill("x =ybegin "),
		"yEnc blanks":     "x" + fill(" ") + "=ybegin",
		"nested":          "--part\n" + fill("Content-Type: multipart/mixed; boundary=part\n\n--part\n"),
		"two readings": "--part\n" + strings.Repeat("Content-Type: message/rfc822\n \nX: y\n\n", 5) +
			fill("Content-Type: multipart/mixed; boundary=part\n \nx\n"),
		"header blocks": fill("Content-Type: text/plain\n\n"),
		"header lines":  "--part\n" + fill("Content-Type: text/plain\n"),
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			for _, media := range []string{"multipart/mixed; boundary=part", "multipart/mixed"} {
				f.Check(Article{Newsgroups: "comp.misc", ContentType: media, Body: body})
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Fatalf("took %v", d)
			}
		})
	}
}

func FuzzCheck(f *testing.F) {
	f.Add("multipart/mixed; boundary=part", "--part\nContent-Type: application/zip\n\nUEsDBA==\n--part--\n")
	f.Add("multipart/signed; boundary=\"a b\"; protocol=\"application/pgp-signature\"", "--a b\n\ntext\n--a b\nContent-Type: application/pgp-signature\n\nx\n--a b--")
	f.Add("message/rfc822", "Content-Type: multipart/mixed;\n boundary=x\n\n--x\n\n--x--")
	f.Add("", "=ybegin\n")
	filter, err := New(DefaultConfig())
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, media, body string) {
		a := Article{Newsgroups: "comp.misc", ContentType: media, Body: body}
		if first, second := filter.Check(a), filter.Check(a); first.Reject != second.Reject {
			t.Fatalf("decision changed: %+v, %+v", first, second)
		}
	})
}
