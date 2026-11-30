// Package cleanfeed evaluates Usenet article policy in process.
package cleanfeed

import (
	"fmt"
	"regexp"
	"strings"
)

// Code is a stable Cleanfeed diagnostic.
type Code string

const (
	BadPath    Code = "CF-BAD-PATH"
	BadHost    Code = "CF-BAD-HOST"
	BadFrom    Code = "CF-BAD-FROM"
	BadSubject Code = "CF-BAD-SUBJECT"
	BadBody    Code = "CF-BAD-BODY"
	BadURL     Code = "CF-BAD-URL"
	Crosspost  Code = "CF-CROSSPOST"
	BinaryMIME Code = "CF-BINARY-MIME"
	BinaryYEnc Code = "CF-BINARY-YENC"
	BinaryUU   Code = "CF-BINARY-UUENCODE"
	Binary64   Code = "CF-BINARY-BASE64"
	HTML       Code = "CF-HTML-ARTICLE"
	HTMLPart   Code = "CF-HTML-MULTIPART"
	PathEmpty  Code = "CF-PATH-EMPTY-TOKEN"
	RepeatBody Code = "CF-EMP-MD5"
	RepeatPHN  Code = "CF-EMP-PHN"
)

// Decision reports the first refusal and the first audit match, if present.
// An empty Reject means the article can continue through intake.
type Decision struct {
	Reject Code
	Audit  Code
}

// Article borrows the caller's unfolded header values and dot-unstuffed body.
// Newsgroups and FollowupTo are the article's destinations as received.
// Body may use LF or CRLF. Check retains none of these strings.
type Article struct {
	MessageID, From, Subject, Path, Newsgroups, FollowupTo string
	ContentType, TransferEncoding, Disposition             string
	InjectionInfo, PostingHost, References                 string
	Body                                                   string
}

// Config describes the supported policy subset. Zero disables MaxFollowups
// and RepeatEntries. The presence of a Filter is the caller's enable switch.
type Config struct {
	MaxFollowups                                  int
	RejectBinary                                  bool
	RejectHTML                                    bool
	ExcludeGroupPrefixes                          []string
	BinaryGroupPrefixes                           []string
	BinaryGroupPatterns                           []string
	HTMLGroupPrefixes, MultipartHTMLGroupPrefixes []string

	BadPaths, BadHosts                                      []string
	BadFrom, BadSubject, BadBody, BadURL                    []string
	TrustedPath, TrustedHost, TrustedFrom, TrustedMessageID []string
	TrustedBypassContent                                    bool

	RepeatEntries int
	RejectRepeats bool
}

// DefaultConfig provides a text-feed policy. Repeat checks initially audit.
func DefaultConfig() Config {
	return Config{
		MaxFollowups: 14, RejectBinary: true, RejectHTML: true,
		ExcludeGroupPrefixes: []string{"mailing.", "linux."},
		BinaryGroupPrefixes: []string{
			"alt.binaries.", "comp.binaries.", "de.alt.dateien", "fur.artwork",
			"fido.", "unidata.", "sfnet.tiedostot", "lucky.freebsd", "alt.security.keydist",
		},
		BinaryGroupPatterns:        []string{`^(?:alt\.anonymous\.messages|rec\.games\.bolo|comp\.security\.pgp\.test)$`},
		HTMLGroupPrefixes:          []string{"relcom.", "microsoft."},
		MultipartHTMLGroupPrefixes: []string{"pgsql.", "relcom.", "gmane."},
		RepeatEntries:              8192,
	}
}

// Filter holds compiled policy and bounded recent history. It is safe for
// concurrent use. Build a new Filter before replacing the current one.
type Filter struct {
	binaryGroups                                     *regexp.Regexp
	cfg                                              Config
	badPaths, badHosts                               map[string]struct{}
	from, subject, body, url                         *regexp.Regexp
	trustedPath, trustedHost, trustedFrom, trustedID *regexp.Regexp
	repeats                                          *repeatState
}

const (
	externalScanBytes = 64 * 1024
	maxListEntries    = 5000
	maxPatternBytes   = 256 * 1024
)

func New(cfg Config) (*Filter, error) {
	if cfg.MaxFollowups < 0 || cfg.RepeatEntries < 0 || cfg.RepeatEntries > 65536 {
		return nil, fmt.Errorf("invalid followup limit or repeat table size")
	}
	cfg.ExcludeGroupPrefixes = append([]string(nil), cfg.ExcludeGroupPrefixes...)
	cfg.BinaryGroupPrefixes = append([]string(nil), cfg.BinaryGroupPrefixes...)
	cfg.HTMLGroupPrefixes = append([]string(nil), cfg.HTMLGroupPrefixes...)
	cfg.MultipartHTMLGroupPrefixes = append([]string(nil), cfg.MultipartHTMLGroupPrefixes...)
	f := &Filter{cfg: cfg}
	f.badPaths = set(cfg.BadPaths)
	f.badHosts = set(cfg.BadHosts)
	for _, rule := range []struct {
		name     string
		patterns []string
		dst      **regexp.Regexp
	}{
		{"binary_groups", cfg.BinaryGroupPatterns, &f.binaryGroups},
		{"bad_from", cfg.BadFrom, &f.from},
		{"bad_subject", cfg.BadSubject, &f.subject},
		{"bad_body", cfg.BadBody, &f.body},
		{"bad_url", cfg.BadURL, &f.url},
		{"trusted_paths", cfg.TrustedPath, &f.trustedPath},
		{"trusted_hosts", cfg.TrustedHost, &f.trustedHost},
		{"trusted_from", cfg.TrustedFrom, &f.trustedFrom},
		{"trusted_message_ids", cfg.TrustedMessageID, &f.trustedID},
	} {
		r, err := compileRules(rule.name, rule.patterns)
		if err != nil {
			return nil, err
		}
		*rule.dst = r
	}
	// Retain only policy values used after compilation.
	f.cfg.BadPaths, f.cfg.BadHosts = nil, nil
	f.cfg.BinaryGroupPatterns = nil
	f.cfg.BadFrom, f.cfg.BadSubject, f.cfg.BadBody, f.cfg.BadURL = nil, nil, nil, nil
	f.cfg.TrustedPath, f.cfg.TrustedHost, f.cfg.TrustedFrom, f.cfg.TrustedMessageID = nil, nil, nil, nil
	if cfg.RepeatEntries > 0 {
		f.repeats = newRepeatState(cfg.RepeatEntries)
	}
	return f, nil
}

func set(values []string) map[string]struct{} {
	m := make(map[string]struct{}, len(values))
	for _, v := range values {
		m[strings.ToLower(v)] = struct{}{}
	}
	return m
}

func compileRules(name string, patterns []string) (*regexp.Regexp, error) {
	if len(patterns) == 0 {
		return nil, nil
	}
	var expr strings.Builder
	for i, pattern := range patterns {
		if i == maxListEntries || len(pattern) > maxPatternBytes-expr.Len()-8 {
			return nil, fmt.Errorf("%s: pattern limit exceeded", name)
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return nil, fmt.Errorf("%s pattern %d: %w", name, i+1, err)
		}
		if i != 0 {
			expr.WriteByte('|')
		}
		expr.WriteString("(?i:")
		expr.WriteString(pattern)
		expr.WriteByte(')')
	}
	r, err := regexp.Compile(expr.String())
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return r, nil
}

func match(re *regexp.Regexp, s string) bool {
	return re != nil && re.MatchString(s)
}

func (f *Filter) Check(a Article) Decision {
	followups := a.FollowupTo
	if followups == "" {
		followups = a.Newsgroups
	}
	cfg := &f.cfg
	if allGroups(a.Newsgroups, cfg.ExcludeGroupPrefixes, nil) && allGroups(followups, cfg.ExcludeGroupPrefixes, nil) {
		return Decision{}
	}
	var result Decision
	if malformedPath(a.Path) {
		result.Audit = PathEmpty
	}
	injector, host, account := postingIdentity(a)
	if _, blocked := f.badHosts[strings.ToLower(host)]; host != "" && blocked {
		result.Reject = BadHost
	} else if _, blocked := f.badHosts[strings.ToLower(injector)]; injector != "" && blocked {
		result.Reject = BadHost
	} else if f.blockedPath(a.Path) {
		result.Reject = BadPath
	} else if cfg.MaxFollowups > 0 && groupCount(followups) > cfg.MaxFollowups {
		result.Reject = Crosspost
	} else {
		result.Reject = f.contentDecision(a, host)
	}
	if result.Reject == "" && f.repeats != nil {
		code, weak := f.repeats.check(a, injector, host, account)
		if code != "" && cfg.RejectRepeats && !weak {
			result.Reject = code
		} else if result.Audit == "" {
			result.Audit = code
		}
	}
	return result
}

func (f *Filter) blockedPath(path string) bool {
	if len(f.badPaths) == 0 {
		return false
	}
	for token := range strings.SplitSeq(path, "!") {
		if _, blocked := f.badPaths[strings.ToLower(strings.TrimSpace(token))]; blocked {
			return true
		}
	}
	return false
}

func (f *Filter) contentDecision(a Article, host string) Code {
	rejectBinary := f.cfg.RejectBinary && !allGroups(a.Newsgroups, f.cfg.BinaryGroupPrefixes, f.binaryGroups)
	rejectHTML := false
	mediaType := leadingMediaType(a.ContentType)
	if f.cfg.RejectHTML {
		switch {
		case mediaType == "text/html":
			rejectHTML = !allGroups(a.Newsgroups, f.cfg.HTMLGroupPrefixes, nil)
		case strings.HasPrefix(mediaType, "multipart/"):
			rejectHTML = !allGroups(a.Newsgroups, f.cfg.MultipartHTMLGroupPrefixes, nil)
		}
	}
	if code := classify(a, mediaType, rejectHTML, rejectBinary); code != "" {
		return code
	}
	if f.cfg.TrustedBypassContent && (match(f.trustedPath, a.Path) || match(f.trustedHost, host) ||
		match(f.trustedFrom, a.From) || match(f.trustedID, a.MessageID)) {
		return ""
	}
	switch {
	case match(f.from, a.From):
		return BadFrom
	case match(f.subject, a.Subject):
		return BadSubject
	case f.body == nil && f.url == nil:
		return ""
	}
	return f.matchBody(a)
}

func allGroups(groups string, prefixes []string, pattern *regexp.Regexp) bool {
	found := false
	for group := range strings.FieldsFuncSeq(groups, groupSeparator) {
		found = true
		matched := false
		for _, prefix := range prefixes {
			if strings.HasPrefix(group, prefix) {
				matched = true
				break
			}
		}
		if !matched && !match(pattern, group) {
			return false
		}
	}
	return found
}

func groupCount(groups string) int {
	n := 0
	for range strings.FieldsFuncSeq(groups, groupSeparator) {
		n++
	}
	return n
}

func groupSeparator(r rune) bool {
	return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
}

func malformedPath(path string) bool {
	if path == "" {
		return false
	}
	return path[0] == '!' || path[len(path)-1] == '!' || strings.Contains(path, "!!!")
}
