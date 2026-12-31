package cleanfeed

import "testing"

func TestBinaryGroupNames(t *testing.T) {
	f, err := New(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	for groups, want := range map[string]Code{
		"de.alt.binaries.test,free.bin,bin.misc": "", "alt.binaries.test": "", "de.alt.binaries.test,de.test": BinaryMIME,
		"alt.binaries.test,alt.binaries.pictures.d": BinaryMIME, "de.alt.binaries.d": BinaryMIME, "alt.chello.binaries": BinaryMIME,
		"comp.robin": BinaryMIME, "comp.binding": BinaryMIME,
	} {
		if got := f.Check(Article{Newsgroups: groups, ContentType: "image/jpeg"}); got.Reject != want {
			t.Errorf("%s: got %+v, want %q", groups, got, want)
		}
	}
}
