package cleanfeed

import (
	"fmt"
	"regexp"
	"strings"
)

// LegacyPolicy configures article rules and PHN exemptions used by Cleanfeed
// sites. Empty expressions disable the corresponding selector.
type LegacyPolicy struct {
	LowCrosspostGroups string
	LowCrosspostMax    int
	MeowGroups         string
	MeowOtherMax       int
	TestGroups         string
	ReportGroups       string
	FloodGroups        string
	PHNExcludeGroups   string
	PHNExemptHosts     string
	PHNIgnoreHostFrom  string
	SkipModeratedPHN   bool
	SkipBinaryPHN      bool
	Rules              []ArticleRule
}

// ArticleRule rejects when every supplied condition matches. Zero disables a
// line or group condition. Early rules precede crosspost and
// media policy. Late rules follow the deny lists and repeat checks.
type ArticleRule struct {
	Code             Code
	Early            bool
	SkipReplies      bool
	SkipReportGroups bool
	MinLines         int
	MaxLines         int
	MinNewsgroups    int
	MinFollowups     int
	XTrace           string
	Subject          string
	Body             string
}

type legacyFilter struct {
	policy                                                                LegacyPolicy
	low, meow, test, reports, flood, phnExclude, phnExempt, phnIgnoreHost *regexp.Regexp
	early, late                                                           []compiledArticleRule
}

type compiledArticleRule struct {
	rule                  ArticleRule
	xTrace, subject, body *regexp.Regexp
}

const maxArticleRules = 32

var siteCode = regexp.MustCompile(`^CF-SITE-[A-Z0-9][A-Z0-9-]{0,47}$`)

func compileLegacy(p *LegacyPolicy) (*legacyFilter, error) {
	if p == nil {
		return nil, nil
	}
	if p.LowCrosspostMax < 0 || p.MeowOtherMax < 0 || len(p.Rules) > maxArticleRules {
		return nil, fmt.Errorf("invalid legacy crosspost limit or too many site rules")
	}
	f := &legacyFilter{policy: *p}
	f.policy.Rules = nil
	for _, field := range []struct {
		name, expr string
		target     **regexp.Regexp
	}{
		{"LowCrosspostGroups", p.LowCrosspostGroups, &f.low},
		{"MeowGroups", p.MeowGroups, &f.meow},
		{"TestGroups", p.TestGroups, &f.test},
		{"ReportGroups", p.ReportGroups, &f.reports},
		{"FloodGroups", p.FloodGroups, &f.flood},
		{"PHNExcludeGroups", p.PHNExcludeGroups, &f.phnExclude},
		{"PHNExemptHosts", p.PHNExemptHosts, &f.phnExempt},
		{"PHNIgnoreHostFrom", p.PHNIgnoreHostFrom, &f.phnIgnoreHost},
	} {
		if err := compileLegacyPattern(field.name, field.expr, field.target); err != nil {
			return nil, err
		}
	}
	for i, rule := range p.Rules {
		if !siteCode.MatchString(string(rule.Code)) ||
			rule.MinLines < 0 || rule.MaxLines < 0 || (rule.MaxLines > 0 && rule.MaxLines < rule.MinLines) ||
			rule.MinNewsgroups < 0 || rule.MinFollowups < 0 ||
			(rule.XTrace == "" && rule.Subject == "" && rule.Body == "") {
			return nil, fmt.Errorf("invalid site rule %d", i+1)
		}
		r := compiledArticleRule{rule: rule}
		for _, field := range []struct {
			name, expr string
			target     **regexp.Regexp
		}{
			{"XTrace", rule.XTrace, &r.xTrace}, {"Subject", rule.Subject, &r.subject}, {"Body", rule.Body, &r.body},
		} {
			if err := compileLegacyPattern(fmt.Sprintf("site rule %d %s", i+1, field.name), field.expr, field.target); err != nil {
				return nil, err
			}
		}
		if rule.Early {
			f.early = append(f.early, r)
		} else {
			f.late = append(f.late, r)
		}
	}
	return f, nil
}

func compileLegacyPattern(name, expr string, target **regexp.Regexp) error {
	if expr == "" {
		return nil
	}
	if len(expr) > maxPatternBytes {
		return fmt.Errorf("%s: pattern is too large", name)
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	*target = re
	return nil
}

func matchArticleRules(rules []compiledArticleRule, a Article, followups string, reportGroups *regexp.Regexp) Code {
	for _, r := range rules {
		p := r.rule
		if p.SkipReplies && a.References != "" ||
			r.xTrace != nil && !match(r.xTrace, a.XTrace) ||
			r.subject != nil && !match(r.subject, a.Subject) {
			continue
		}
		if p.SkipReportGroups && allGroups(a.Newsgroups, nil, reportGroups) {
			continue
		}
		if p.MinNewsgroups > 0 && groupCount(a.Newsgroups) < p.MinNewsgroups ||
			p.MinFollowups > 0 && groupCount(followups) < p.MinFollowups {
			continue
		}
		if p.MinLines > 0 || p.MaxLines > 0 {
			lines := a.lineCount()
			if lines < p.MinLines || p.MaxLines > 0 && lines > p.MaxLines {
				continue
			}
		}
		if r.body == nil || match(r.body, a.Body) {
			return p.Code
		}
	}
	return ""
}

func (a Article) lineCount() int {
	if a.Lines > 0 || a.Body == "" {
		return a.Lines
	}
	n := strings.Count(a.Body, "\n")
	if !strings.HasSuffix(a.Body, "\n") {
		n++
	}
	return n
}

func matchedGroups(groups string, pattern *regexp.Regexp) int {
	if pattern == nil {
		return 0
	}
	n := 0
	for group := range strings.FieldsFuncSeq(groups, groupSeparator) {
		if pattern.MatchString(group) {
			n++
		}
	}
	return n
}

func (f *legacyFilter) crosspost(groups, followups string, n int) Code {
	p := &f.policy
	if p.LowCrosspostMax > 0 && n > p.LowCrosspostMax &&
		(matchedGroups(groups, f.low) > 0 || matchedGroups(followups, f.low) > 0) {
		return Crosspost
	}
	if p.MeowOtherMax > 0 && n > p.MeowOtherMax {
		followupMatches := matchedGroups(followups, f.meow)
		if n-followupMatches > p.MeowOtherMax && (followupMatches > 0 || matchedGroups(groups, f.meow) > 0) {
			return CrosspostTopic
		}
	}
	if testCount := matchedGroups(groups, f.test); testCount > 2 || testCount > 0 && n > 4 {
		return CrosspostTest
	}
	return ""
}

func (f *legacyFilter) phnEligible(a Article, followups string, binaryGroup bool) bool {
	return !(f.policy.SkipModeratedPHN && a.AllModerated) &&
		!(f.policy.SkipBinaryPHN && binaryGroup && a.lineCount() > 100) &&
		!allGroups(a.Newsgroups, nil, f.reports) && !allGroups(a.Newsgroups, nil, f.test) &&
		!(allGroups(a.Newsgroups, nil, f.phnExclude) && (followups == "" || allGroups(followups, nil, f.phnExclude))) &&
		matchedGroups(a.Newsgroups, f.flood) == 0 && matchedGroups(followups, f.flood) == 0
}

type poster struct {
	injector, identity, source, host string
	weak                             bool
}

func legacyPoster(a Article, ignoreHost *regexp.Regexp) poster {
	name, postingHost, postingAccount := legacyInjectionInfo(a.InjectionInfo)
	injector := normalizeHost(name)
	if injector == "" {
		trace := strings.TrimSpace(a.XTrace)
		if end := strings.IndexAny(trace, " \t"); end > 0 && strings.Contains(trace[:end], ".") {
			injector = normalizeHost(trace[:end])
		}
	}
	var posted, pathHost string
	var pastPosted bool
	for token := range strings.SplitSeq(a.Path, "!") {
		if strings.EqualFold(token, ".POSTED") {
			pastPosted = true
		} else if len(token) > len(".POSTED.") && strings.EqualFold(token[:len(".POSTED.")], ".POSTED.") {
			pastPosted = true
			if source := normalizeHost(token[len(".POSTED."):]); source != "" {
				posted = source
			}
		} else if !pastPosted && !strings.HasPrefix(token, ".") && strings.Contains(token, ".") {
			pathHost = normalizeHost(token)
		}
	}
	if injector == "" {
		injector = pathHost
	}
	host := normalizeHost(postingHost)
	hostSource := "injection_posting_host"
	if host == "" {
		host, hostSource = normalizeHost(a.PostingHost), "nntp_posting_host"
	}
	p := poster{injector: injector, host: host}
	account := safeIdentity(postingAccount)
	switch {
	case injector != "" && account != "":
		p.source, p.identity = "posting_account", account
	case host != "" && !match(ignoreHost, injector):
		p.source, p.identity = hostSource, host
	case posted != "":
		p.source, p.identity = "path_posted_source", posted
	default:
		p.source, p.identity, p.weak = "shared_injector", injector, true
	}
	return p
}

func legacyInjectionInfo(value string) (injector, host, account string) {
	if value == "" {
		return "", "", ""
	}
	if name, params := injectionInfo(stripExtendedPostingParameters(value)); name != "" {
		return name, params["posting-host"], params["posting-account"]
	}
	// Injection-Info permits comments that mime.ParseMediaType rejects.
	// Parse again after stripping only comments outside quoted values.
	if stripped := stripInjectionComments(value); stripped != "" {
		if name, params := injectionInfo(stripExtendedPostingParameters(stripped)); name != "" {
			return name, params["posting-host"], params["posting-account"]
		}
	}
	// Malformed parameters cannot provide a strong identity.
	value = strings.TrimSpace(value)
	end := strings.IndexAny(value, " \t;")
	if end > 0 {
		injector = value[:end]
	}
	return injector, "", ""
}

// Only literal posting-account and posting-host parameters carry PHN identity.
// The MIME parser otherwise promotes RFC 2231 extensions to those names.
func stripExtendedPostingParameters(value string) string {
	if !strings.Contains(value, "*") {
		return value
	}
	var cleaned strings.Builder
	var quoted bool
	start, keep := -1, 0
	for i := 0; i <= len(value); i++ {
		c := byte(0)
		if i < len(value) {
			c = value[i]
		}
		switch {
		case c == '\\' && quoted:
			i++
		case c == '"':
			quoted = !quoted
		case i == len(value) || c == ';' && !quoted:
			if start >= 0 {
				name, _, ok := strings.Cut(value[start+1:i], "=")
				name, _, extended := strings.Cut(strings.TrimSpace(name), "*")
				if ok && extended && (strings.EqualFold(name, "posting-host") || strings.EqualFold(name, "posting-account")) {
					cleaned.WriteString(value[keep:start])
					keep = i
				}
			}
			start = i
		}
	}
	if keep == 0 {
		return value
	}
	cleaned.WriteString(value[keep:])
	return cleaned.String()
}

func stripInjectionComments(value string) string {
	if !strings.Contains(value, "(") {
		return ""
	}
	var clean strings.Builder
	var quoted bool
	start, depth := 0, 0
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == '\\' && (quoted || depth > 0) {
			i++
			continue
		}
		if depth > 0 {
			switch c {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					start = i + 1
				}
			}
			continue
		}
		switch {
		case c == '"':
			quoted = !quoted
		case c == '(' && !quoted:
			clean.WriteString(value[start:i])
			clean.WriteByte(' ')
			depth = 1
		}
	}
	if depth != 0 || quoted || start == 0 {
		return ""
	}
	clean.WriteString(value[start:])
	return clean.String()
}

func normalizeHost(value string) string {
	return strings.ToLower(safeIdentity(value))
}

func safeIdentity(value string) string {
	value = strings.TrimSpace(value)
	value = value[:min(len(value), 512)]
	if strings.IndexFunc(value, func(r rune) bool { return r < ' ' || r == 127 }) >= 0 {
		return ""
	}
	return value
}
