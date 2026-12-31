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
	BadPath        Code = "CF-BAD-PATH"
	BadHost        Code = "CF-BAD-HOST"
	BadFrom        Code = "CF-BAD-FROM"
	BadSender      Code = "CF-BAD-SENDER"
	BadReplyTo     Code = "CF-BAD-REPLY-TO"
	BadSubject     Code = "CF-BAD-SUBJECT"
	BadAgent       Code = "CF-BAD-AGENT"
	BadBody        Code = "CF-BAD-BODY"
	BadURL         Code = "CF-BAD-URL"
	Crosspost      Code = "CF-CROSSPOST"
	CrosspostTopic Code = "CF-CROSSPOST-TOPIC"
	CrosspostTest  Code = "CF-CROSSPOST-TEST"
	BinaryMIME     Code = "CF-BINARY-MIME"
	BinaryYEnc     Code = "CF-BINARY-YENC"
	BinaryUU       Code = "CF-BINARY-UUENCODE"
	Binary64       Code = "CF-BINARY-BASE64"
	HTML           Code = "CF-HTML-ARTICLE"
	HTMLPart       Code = "CF-HTML-MULTIPART"
	HTMLAttachment Code = "CF-HTML-ATTACHMENT"
	PathEmpty      Code = "CF-PATH-EMPTY-TOKEN"
	RepeatBody     Code = "CF-EMP-MD5"
	RepeatPHN      Code = "CF-EMP-PHN"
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
// A non-empty Control marks a control message: like Cleanfeed, Check then
// applies only the host and Path deny lists and the Path audit. Set it only
// for articles the caller handles as control messages.
// UserAgent holds the values of the fields that name the posting program, such as
// User-Agent and X-Newsreader, one per line.
type Article struct {
	MessageID, From, Subject, Path, Newsgroups, FollowupTo string
	Control                                                string
	ContentType, TransferEncoding, Disposition             string
	InjectionInfo, PostingHost, References                 string
	Body                                                   string
	Sender, ReplyTo, XTrace, UserAgent                     string
	Lines                                                  int
	AllModerated                                           bool
}

// Thresholds controls three count-based detectors. Zero disables that detector.
type Thresholds struct {
	RawBase64Lines int
	RepeatBody     int
	RepeatPoster   int
}

const (
	MaxBodyRepeatCutoff   = 84
	MaxPosterRepeatCutoff = 199
	MaxRepeatEntries      = 65536
)

func defaultThresholds() Thresholds {
	return Thresholds{RawBase64Lines: 150, RepeatBody: 5, RepeatPoster: 150}
}

// Config describes the supported policy subset. Zero disables MaxFollowups
// and RepeatEntries. The presence of a Filter is the caller's enable switch.
type Config struct {
	MaxFollowups                                  int
	RejectBinary                                  bool
	RejectAllBinary                               bool
	RejectHTML                                    bool
	SkipPathAudit                                 bool
	Thresholds                                    *Thresholds // nil uses the default thresholds
	ExcludeGroupPrefixes                          []string
	BinaryGroupPrefixes                           []string
	BinaryGroupPatterns                           []string
	TextGroupPatterns                             []string // No binaries, whatever the two above say.
	HTMLGroupPrefixes, MultipartHTMLGroupPrefixes []string

	BadPaths, BadHosts                                      []string
	BadFrom, BadAgents, BadSubject, BadBody, BadURL         []string
	TrustedPath, TrustedHost, TrustedFrom, TrustedMessageID []string
	TrustedBypassContent                                    bool

	RepeatEntries int
	RejectRepeats bool
	Legacy        *LegacyPolicy
}

// DefaultConfig provides a text-feed policy. Repeat checks initially audit.
func DefaultConfig() Config {
	limits := defaultThresholds()
	return Config{
		MaxFollowups: 14, RejectBinary: true, RejectHTML: true, Thresholds: &limits,
		ExcludeGroupPrefixes: []string{"mailing.", "linux."},
		BinaryGroupPrefixes: []string{
			"alt.binaries.", "comp.binaries.", "de.alt.dateien", "fur.artwork",
			"fido.", "unidata.", "sfnet.tiedostot", "lucky.freebsd", "alt.security.keydist",
		},
		BinaryGroupPatterns:        []string{`^bin[a.]|\.bin(?:[aei.]|$)`, `^(?:alt\.anonymous\.messages|rec\.games\.bolo|comp\.security\.pgp\.test)$`},
		TextGroupPatterns:          []string{`\.d$|^alt\.chello`},
		HTMLGroupPrefixes:          []string{"relcom.", "microsoft."},
		MultipartHTMLGroupPrefixes: []string{"pgsql.", "relcom.", "gmane."},
		RepeatEntries:              8192,
	}
}

// Filter holds compiled policy and bounded recent history. It is safe for
// concurrent use. Build a new Filter before replacing the current one.
type Filter struct {
	legacy                                           *legacyFilter
	limits                                           Thresholds
	binaryGroups, textGroups                         *regexp.Regexp
	cfg                                              Config
	badPaths, badHosts                               map[string]struct{}
	from, agent, subject, body, url                  *regexp.Regexp
	trustedPath, trustedHost, trustedFrom, trustedID *regexp.Regexp
	repeats                                          *repeatState
}

const (
	externalScanBytes = 64 * 1024
	maxListEntries    = 5000
	maxPatternBytes   = 256 * 1024
)

func New(cfg Config) (*Filter, error) {
	if cfg.MaxFollowups < 0 || cfg.RepeatEntries < 0 || cfg.RepeatEntries > MaxRepeatEntries {
		return nil, fmt.Errorf("invalid followup limit or repeat table size")
	}
	limits := defaultThresholds()
	if cfg.Thresholds != nil {
		limits = *cfg.Thresholds
	}
	if limits.RawBase64Lines < 0 || limits.RepeatBody < 0 || limits.RepeatBody > MaxBodyRepeatCutoff ||
		limits.RepeatPoster < 0 || limits.RepeatPoster > MaxPosterRepeatCutoff {
		return nil, fmt.Errorf("invalid Cleanfeed detector threshold")
	}
	cfg.Thresholds = nil
	cfg.ExcludeGroupPrefixes = append([]string(nil), cfg.ExcludeGroupPrefixes...)
	cfg.BinaryGroupPrefixes = append([]string(nil), cfg.BinaryGroupPrefixes...)
	cfg.HTMLGroupPrefixes = append([]string(nil), cfg.HTMLGroupPrefixes...)
	cfg.MultipartHTMLGroupPrefixes = append([]string(nil), cfg.MultipartHTMLGroupPrefixes...)
	legacy, err := compileLegacy(cfg.Legacy)
	if err != nil {
		return nil, err
	}
	cfg.Legacy = nil
	f := &Filter{cfg: cfg, limits: limits, legacy: legacy}
	f.badPaths = set(cfg.BadPaths)
	f.badHosts = set(cfg.BadHosts)
	for _, rule := range []struct {
		name     string
		patterns []string
		dst      **regexp.Regexp
	}{
		{"binary_groups", cfg.BinaryGroupPatterns, &f.binaryGroups},
		{"TextGroupPatterns", cfg.TextGroupPatterns, &f.textGroups},
		{"bad_from", cfg.BadFrom, &f.from},
		{"bad_agents", cfg.BadAgents, &f.agent},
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
	f.cfg.BinaryGroupPatterns, f.cfg.TextGroupPatterns = nil, nil
	f.cfg.BadFrom, f.cfg.BadAgents, f.cfg.BadSubject, f.cfg.BadBody, f.cfg.BadURL = nil, nil, nil, nil, nil
	f.cfg.TrustedPath, f.cfg.TrustedHost, f.cfg.TrustedFrom, f.cfg.TrustedMessageID = nil, nil, nil, nil
	if cfg.RepeatEntries > 0 && (limits.RepeatBody > 0 || limits.RepeatPoster > 0) {
		f.repeats = newRepeatState(cfg.RepeatEntries, limits)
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
		pattern = trimEmptyAlternatives(pattern)
		if pattern == "" {
			continue
		}
		if i == maxListEntries || len(pattern) > maxPatternBytes-expr.Len()-8 {
			return nil, fmt.Errorf("%s: pattern limit exceeded", name)
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return nil, fmt.Errorf("%s pattern %d: %w", name, i+1, err)
		}
		if expr.Len() != 0 {
			expr.WriteByte('|')
		}
		expr.WriteString("(?i:")
		expr.WriteString(pattern)
		expr.WriteByte(')')
	}
	if expr.Len() == 0 {
		return nil, nil
	}
	r, err := regexp.Compile(expr.String())
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return r, nil
}

// trimEmptyAlternatives drops each unescaped "|" of a list rule that has nothing
// before it or after it, or follows another one. The empty alternative it leaves
// would match every article.
func trimEmptyAlternatives(pattern string) string {
	var kept strings.Builder
	escaped, bar := false, false
	for i := range len(pattern) {
		c := pattern[i]
		if c == '|' && !escaped {
			bar = kept.Len() != 0
			continue
		}
		if bar {
			kept.WriteByte('|')
			bar = false
		}
		kept.WriteByte(c)
		escaped = c == '\\' && !escaped
	}
	return kept.String()
}

func match(re *regexp.Regexp, s string) bool {
	return re != nil && re.MatchString(s)
}

// matchLine reports whether re matches a line of s that is not blank.
func matchLine(re *regexp.Regexp, s string) bool {
	if re == nil {
		return false
	}
	for line := range strings.SplitSeq(s, "\n") {
		if line = strings.TrimSpace(line); line != "" && re.MatchString(line) {
			return true
		}
	}
	return false
}

func (f *Filter) Check(a Article) Decision {
	followups := a.FollowupTo
	if followups == "" {
		followups = a.Newsgroups
	}
	if strings.TrimSpace(followups) == "poster" {
		followups = "" // A reply by mail adds no destination.
	}
	if strings.ContainsAny(a.Path, " \t\r\n") {
		a.Path = strings.Join(strings.Fields(a.Path), "") // As innd reads it.
	}
	cfg := &f.cfg
	if allGroups(a.Newsgroups, cfg.ExcludeGroupPrefixes, nil) &&
		(followups == "" || allGroups(followups, cfg.ExcludeGroupPrefixes, nil)) {
		return Decision{}
	}
	var result Decision
	if !cfg.SkipPathAudit && malformedPath(a.Path) {
		result.Audit = PathEmpty
	}
	var injector, host, account string
	var identity poster
	if f.legacy == nil {
		injector, host, account = postingIdentity(a)
	} else {
		identity = legacyPoster(a, f.legacy.phnIgnoreHost)
		host = identity.host
	}
	if _, blocked := f.badHosts[strings.ToLower(host)]; host != "" && blocked {
		result.Reject = BadHost
	} else if _, blocked := f.badHosts[strings.ToLower(injector)]; f.legacy == nil && injector != "" && blocked {
		result.Reject = BadHost
	} else if f.blockedPath(a.Path) {
		result.Reject = BadPath
	}
	if result.Reject != "" || a.Control != "" {
		return result
	}

	if f.legacy != nil {
		result.Reject = matchArticleRules(f.legacy.early, a, followups, f.legacy.reports)
		if result.Reject != "" {
			return result
		}
	}
	n := groupCount(followups)
	if cfg.MaxFollowups > 0 && n > cfg.MaxFollowups {
		result.Reject = Crosspost
		return result
	}
	if f.legacy != nil {
		if code := f.legacy.crosspost(a.Newsgroups, followups, n); code != "" {
			result.Reject = code
			return result
		}
	}
	binaryGroup := (cfg.RejectBinary || f.legacy != nil && f.legacy.policy.SkipBinaryPHN) && allGroups(a.Newsgroups, cfg.BinaryGroupPrefixes, f.binaryGroups) &&
		matchedGroups(a.Newsgroups, f.textGroups) == 0
	result.Reject = f.mediaDecision(a, binaryGroup)
	if result.Reject != "" {
		return result
	}
	if f.legacy == nil {
		result.Reject = f.matchContent(a, host)
		if result.Reject == "" {
			f.checkRepeats(&result, a, injector, host, account, nil, f.limits)
		}
		return result
	}

	limits := f.limits
	if limits.RepeatPoster > 0 && (!f.legacy.phnEligible(a, followups, binaryGroup) ||
		identity.identity != "" && match(f.legacy.phnExempt, identity.identity) ||
		identity.injector != "" && match(f.legacy.phnExempt, identity.injector)) {
		limits.RepeatPoster = 0
	}
	if limits.RepeatPoster > 0 || limits.RepeatBody > 0 {
		f.checkRepeats(&result, a, identity.injector, "", "", &identity, limits)
	}
	if result.Reject == "" {
		result.Reject = f.matchContent(a, host)
	}
	if result.Reject == "" {
		result.Reject = matchArticleRules(f.legacy.late, a, followups, f.legacy.reports)
	}
	return result
}

func (f *Filter) checkRepeats(result *Decision, a Article, injector, host, account string, identity *poster, limits Thresholds) {
	if f.repeats == nil {
		return
	}
	code, weak := f.repeats.check(a, injector, host, account, limits, identity)
	if code != "" && f.cfg.RejectRepeats && !weak {
		result.Reject = code
	} else if result.Audit == "" {
		result.Audit = code
	}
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

func (f *Filter) mediaDecision(a Article, binaryGroup bool) Code {
	rejectBinary := f.cfg.RejectAllBinary || f.cfg.RejectBinary && !binaryGroup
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
	return classify(a, mediaType, rejectHTML, rejectBinary, f.limits.RawBase64Lines)
}

func (f *Filter) matchContent(a Article, host string) Code {
	if f.cfg.TrustedBypassContent && (match(f.trustedPath, a.Path) || match(f.trustedHost, host) ||
		match(f.trustedFrom, a.From) || match(f.trustedID, a.MessageID)) {
		return ""
	}
	switch {
	case f.legacy != nil && match(f.from, a.ReplyTo):
		return BadReplyTo
	case f.legacy != nil && match(f.from, a.Sender):
		return BadSender
	case match(f.from, a.From):
		return BadFrom
	case matchLine(f.agent, a.UserAgent):
		return BadAgent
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
