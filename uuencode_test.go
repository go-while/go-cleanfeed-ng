package cleanfeed

import (
	"strings"
	"testing"
)

func TestBeginLine(t *testing.T) {
	f, err := New(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	for body, want := range map[string]Code{
		"We should\nbegin 2026 with a new form.\nIT IS HIGH TIME.\n\nMore\nbegin 2027 as well\n": "",
		"We could\nbegin 2026 with hope":                                     "",
		"They had to\nbegin 100 metres from the gate.\n\nMuch later\n":       "",
		"begin 644 a.bin\r\n#86)C\r\n`\r\nend\r\n":                           BinaryUU,
		"begin 644 a.bin\n#86)CX\n":                                          BinaryUU,
		"begin 0644 a file.bin\nM" + strings.Repeat("AB!@", 15) + "\n":       BinaryUU,
		"begin 644 a.zip\nh" + strings.Repeat("a1+-", 15) + "\n+\nend\n":     BinaryUU,
		strings.Repeat("text\n", 70000) + "begin 644 a.bin\n#86)C\n`\nend\n": BinaryUU,
	} {
		if got := f.Check(Article{Newsgroups: "comp.misc", Body: body}); got.Reject != want {
			t.Errorf("%.60q: got %+v, want %q", body, got, want)
		}
	}
}

func TestUUEncodedLines(t *testing.T) {
	for line, want := range map[string]bool{
		"#86)C": true, "#86)C  \t\r": true, " \t#86)C": true, "#86)CX": true, "#86)CX  ": true, "\"04(`": true,
		"!    ": true, "_" + strings.Repeat("A", 84): true, "h" + strings.Repeat("Zz09", 15) + " \r": true,
		"": false, "\r": false, "`": false, " ": false, "#86)": false, "#86)CXY": false, "#86)c": false, "#86)Cx": false,
		"#": false, "h": false, "h" + strings.Repeat("Zz09", 15) + "a": false, "h" + strings.Repeat("Zz0_", 15): false,
		"a sentence": false, "\xff": false,
	} {
		if got := uuData(line); got != want {
			t.Errorf("%q: got %v", line, got)
		}
	}
}
