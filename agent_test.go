package cleanfeed

import "testing"

func TestBadAgents(t *testing.T) {
	cfg, err := ApplyLists(DefaultConfig(), map[string]string{"bad_agents": "# programs\n^spot(?:net|web|ycommunity)\\b\n^camelsystem powerpost\n^newspost/2\\.1\\.1$\n^binvault\nbenbotx|\n"})
	if err != nil {
		t.Fatal(err)
	}
	listed, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	open, err := New(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	for agent, want := range map[string]Code{
		"Spotnet 3.0.0.8": BadAgent, "SpotWeb v0.69.41.35": BadAgent, "SpotyCommunity 1.4.410": BadAgent,
		"Camelsystem Powerpost 11": BadAgent, "newspost/2.1.1": BadAgent, "BinVault": BadAgent, "a BenBotX": BadAgent,
		"Mozilla/5.0\nSpotnet 3.0.0.8": BadAgent, "Mozilla/5.0\r\n newspost/2.1.1 \r\n": BadAgent,
		"": "", "\n \n": "", "Mozilla Thunderbird": "", "slrn/1.0.3 (Linux)": "", "Forte Agent 8.00\nnewspost/2.1.10": "",
		"tin/2.6.2-20221225 (\"Pittyvaich\") (Linux/6.1.0 (x86_64))": "", "Gnus/5.13 (Gnus v5.13)": "", "A spotnet reader": "",
	} {
		if got := listed.Check(Article{Newsgroups: "comp.misc", UserAgent: agent}); got.Reject != want {
			t.Errorf("%q: got %+v, want %q", agent, got, want)
		}
		if got := open.Check(Article{Newsgroups: "comp.misc", UserAgent: agent}); got.Reject != "" {
			t.Errorf("%q without a list: got %+v", agent, got)
		}
	}
}
