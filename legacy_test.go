package cleanfeed

import "testing"

func TestLegacySitePolicy(t *testing.T) {
	const google = "CF-SITE-GOOGLE-SUBJECT"
	const mi5 = "CF-SITE-MI5"
	cfg := DefaultConfig()
	cfg.MaxFollowups = 8
	cfg.RejectAllBinary = true
	cfg.RepeatEntries = 0
	cfg.BadFrom = []string{`^blocked@example[.]test$`}
	cfg.Legacy = &LegacyPolicy{
		LowCrosspostGroups: "test|jobs|forsale", LowCrosspostMax: 3,
		MeowGroups: `^alt[.]meow$`, MeowOtherMax: 4, TestGroups: `^alt[.]test$`, ReportGroups: `^news[.]reports$`,
		Rules: []ArticleRule{
			{Code: google, Early: true, SkipReplies: true, SkipReportGroups: true, XTrace: `posting[.]example`, Subject: `(?im)^An advertisement`},
			{Code: mi5, SkipReplies: true, MinLines: 26, MaxLines: 149, MinNewsgroups: 5, MinFollowups: 5, Body: "MI5"},
		},
	}
	filter, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	const fiveGroups = "comp.a,comp.b,comp.c,comp.d,comp.e"
	for _, tc := range []struct {
		name string
		a    Article
		want Code
	}{
		{"Google hook", Article{Newsgroups: "comp.a", XTrace: "posting.example 123", Subject: "AN ADVERTISEMENT"}, google},
		{"Google requires X-Trace", Article{Newsgroups: "comp.a", Subject: "An advertisement"}, ""},
		{"Google ignores reports", Article{Newsgroups: "news.reports", XTrace: "posting.example 123", Subject: "An advertisement"}, ""},
		{"Google ignores replies", Article{Newsgroups: "comp.a", XTrace: "posting.example 123", Subject: "An advertisement", References: "<r@example.test>"}, ""},
		{"MI5 minimum", Article{Newsgroups: fiveGroups, Lines: 26, Body: "MI5"}, mi5},
		{"MI5 maximum", Article{Newsgroups: fiveGroups, Lines: 149, Body: "MI5"}, mi5},
		{"MI5 too short", Article{Newsgroups: fiveGroups, Lines: 25, Body: "MI5"}, ""},
		{"MI5 too long", Article{Newsgroups: fiveGroups, Lines: 150, Body: "MI5"}, ""},
		{"MI5 narrow followups", Article{Newsgroups: fiveGroups, FollowupTo: "comp.a", Lines: 26, Body: "MI5"}, ""},
		{"MI5 narrow destinations", Article{Newsgroups: "comp.a", FollowupTo: fiveGroups, Lines: 26, Body: "MI5"}, ""},
		{"MI5 ignores replies", Article{Newsgroups: fiveGroups, Lines: 26, Body: "MI5", References: "<r@example.test>"}, ""},
		{"sender list", Article{Newsgroups: "comp.a", Sender: "blocked@example.test"}, BadSender},
		{"reply-to list", Article{Newsgroups: "comp.a", ReplyTo: "blocked@example.test"}, BadReplyTo},
		{"lower crosspost ceiling", Article{Newsgroups: "comp.jobs", FollowupTo: "comp.a,comp.b,comp.c,comp.d"}, Crosspost},
		{"topic counts followups", Article{Newsgroups: "alt.meow", FollowupTo: fiveGroups}, CrosspostTopic},
		{"topic targets included", Article{Newsgroups: "alt.meow", FollowupTo: "alt.meow,comp.b,comp.c,comp.d,comp.e"}, ""},
		{"general crosspost ceiling", Article{Newsgroups: fiveGroups + ",comp.f,comp.g,comp.h,comp.i"}, Crosspost},
		{"test crosspost", Article{Newsgroups: "alt.test", FollowupTo: fiveGroups}, Crosspost},
		{"binary even in binary group", Article{Newsgroups: "alt.binaries.a", ContentType: "application/octet-stream"}, BinaryMIME},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if d := filter.Check(tc.a); d.Reject != tc.want {
				t.Fatalf("got %+v, want refusal %q", d, tc.want)
			}
		})
	}
}

func TestLegacyPHN(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Thresholds = &Thresholds{RepeatPoster: 1}
	cfg.RejectRepeats = true
	cfg.Legacy = &LegacyPolicy{
		TestGroups: `^alt[.]test$`, ReportGroups: `^news[.]reports$`,
		FloodGroups: `^sci[.]crypt$`, PHNExcludeGroups: `^alt[.]exempt$`,
		PHNIgnoreHostFrom: `^newsguy[.]test$`, SkipModeratedPHN: true,
	}
	const account = `relay.example; posting-account="alpha"`
	for _, tc := range []struct {
		name string
		a    Article
		want Decision
	}{
		{"account", Article{Newsgroups: "comp.a", InjectionInfo: account}, Decision{Reject: RepeatPHN}},
		{"account with comments", Article{Newsgroups: "comp.a", InjectionInfo: account + " (metadata)"}, Decision{Reject: RepeatPHN}},
		{"account after nested comment", Article{Newsgroups: "comp.a", InjectionInfo: `relay.example (comment (nest\)ed)); posting-account="alpha"`}, Decision{Reject: RepeatPHN}},
		{"posting host with comments", Article{Newsgroups: "comp.a", InjectionInfo: `relay.example; posting-host="192.0.2.1" (metadata)`}, Decision{Reject: RepeatPHN}},
		{"opaque logging data", Article{Newsgroups: "comp.a", InjectionInfo: `relay.example; logging-data="scope; posting-account=common" (metadata)`}, Decision{Audit: RepeatPHN}},
		{"extended parameter without literal", Article{Newsgroups: "comp.a", InjectionInfo: `relay.example; posting-account*=utf-8''shared`}, Decision{Audit: RepeatPHN}},
		{"strong Path source", Article{Newsgroups: "comp.a", Path: "relay.example!.POSTED.192.0.2.1!not-for-mail"}, Decision{Reject: RepeatPHN}},
		{"shared injector", Article{Newsgroups: "comp.a", XTrace: "relay.example\t123"}, Decision{Audit: RepeatPHN}},
		{"unreliable posting host", Article{Newsgroups: "comp.a", InjectionInfo: `newsguy.test; posting-host="192.0.2.1"`}, Decision{Audit: RepeatPHN}},
		{"flood group", Article{Newsgroups: "comp.a", FollowupTo: "sci.crypt", InjectionInfo: account}, Decision{}},
		{"partly exempt", Article{Newsgroups: "comp.a,alt.exempt", InjectionInfo: account}, Decision{Reject: RepeatPHN}},
		{"exempt with ordinary followups", Article{Newsgroups: "alt.exempt", FollowupTo: "comp.a", InjectionInfo: account}, Decision{Reject: RepeatPHN}},
		{"fully exempt", Article{Newsgroups: "alt.exempt", InjectionInfo: account}, Decision{}},
		{"test group", Article{Newsgroups: "alt.test", InjectionInfo: account}, Decision{}},
		{"reports", Article{Newsgroups: "news.reports", InjectionInfo: account}, Decision{}},
		{"moderated", Article{Newsgroups: "comp.a", InjectionInfo: account, AllModerated: true}, Decision{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			filter, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			a := tc.a
			a.MessageID = "<first@example.test>"
			if d := filter.Check(a); d != (Decision{}) {
				t.Fatalf("first article: got %+v", d)
			}
			a.MessageID = "<second@example.test>"
			if d := filter.Check(a); d != tc.want {
				t.Fatalf("second article: got %+v, want %+v", d, tc.want)
			}
		})
	}
}
