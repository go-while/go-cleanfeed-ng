package cleanfeed

import (
	"encoding/base64"
	"io"
	"mime"
	"regexp"
	"strings"
)

const (
	binaryHead = 256 * 1024
	binaryTail = 16 * 1024
)

var uuStart = regexp.MustCompile(`^begin[ \t]+[0-7]{3,4}[ \t]+\S`)

var urlPattern = regexp.MustCompile(`(?i)\b(?:https?://|ftp://|www\.)[^\s<>"']+`)

func (f *Filter) matchBody(a Article) Code {
	body := a.Body[:min(len(a.Body), externalScanBytes)]
	if strings.EqualFold(strings.TrimSpace(a.TransferEncoding), "base64") &&
		strings.HasPrefix(strings.ToLower(strings.TrimSpace(a.ContentType)), "text/") {
		// Limit both the decoder's input and its output even on unusually
		// folded or malformed input.
		input := a.Body[:min(len(a.Body), externalScanBytes*2)]
		d := base64.NewDecoder(base64.StdEncoding, strings.NewReader(input))
		decoded, _ := io.ReadAll(io.LimitReader(d, externalScanBytes))
		body = string(decoded)
	}
	if match(f.body, body) {
		return BadBody
	}
	if f.url == nil || !hasURLMarker(body) {
		return ""
	}
	for len(body) != 0 {
		idx := urlPattern.FindStringIndex(body)
		if idx == nil {
			break
		}
		if match(f.url, body[idx[0]:idx[1]]) {
			return BadURL
		}
		body = body[idx[1]:]
	}
	return ""
}

func hasURLMarker(body string) bool {
	if strings.Contains(body, "://") {
		return true
	}
	for {
		dot := strings.IndexByte(body, '.')
		if dot < 0 {
			return false
		}
		if dot >= 3 && strings.EqualFold(body[dot-3:dot], "www") {
			return true
		}
		body = body[dot+1:]
	}
}

func classify(a Article, mediaType string, rejectHTML, rejectBinary bool, rawBase64Lines int) Code {
	if !rejectHTML && !rejectBinary {
		return ""
	}
	head := a.Body
	var tail string
	if len(head) > binaryHead+binaryTail {
		tail = head[len(head)-binaryTail:]
		head = head[:binaryHead]
	}
	if a.ContentType != "" || a.Disposition != "" {
		mimeTail := tail
		if len(tail) > 0 && a.Body[len(a.Body)-len(tail)-1] != '\n' {
			_, mimeTail, _ = strings.Cut(tail, "\n")
		}
		if c := classifyMIME(a.ContentType, mediaType, a.Disposition, a.TransferEncoding, head, mimeTail, rejectHTML, rejectBinary, 0); c != "" {
			return c
		}
	}
	if !rejectBinary {
		return ""
	}
	if hasYEncBegin(a.Body) {
		return BinaryYEnc
	}
	if strings.HasPrefix(mediaType, "text/") && strings.EqualFold(strings.TrimSpace(a.TransferEncoding), "base64") {
		rawBase64Lines = 0 // The lines of an encoded text body are no raw Base64.
	}
	var uu, b64 int
	for _, window := range [2]string{head, tail} {
		uu = 0 // A truncated gap cannot join two runs of uuencoded lines.
		begun := false
		for line := range strings.SplitSeq(window, "\n") {
			if begun && uuData(line) {
				return BinaryUU
			}
			line = strings.Trim(line, " \t\r")
			begun = len(line) != 0 && line[0] == 'b' && uuStart.MatchString(line)
			if len(line) == 0 {
				uu = 0
				continue
			}
			uuline := strings.TrimLeft(line, "|> \t")
			if len(uuline) >= 61 && len(uuline) <= 62 && uuline[0] == 'M' && uuLine(uuline[1:]) {
				uu++
				if uu >= 4 {
					return BinaryUU
				}
			} else {
				uu = 0
			}
			if rawBase64Lines > 0 && len(line) >= 59 && len(line) <= 78 && base64Line(line) {
				b64++
				if b64 > rawBase64Lines {
					return Binary64
				}
			}
		}
	}
	return ""
}

// hasYEncBegin reports a =ybegin line anywhere in body. Only blanks may stand
// before the marker, so a quoted line or a mention in a sentence is text.
func hasYEncBegin(body string) bool {
	const marker = "=ybegin"
	for from := 0; ; {
		i := strings.Index(body[from:], marker)
		if i < 0 {
			return false
		}
		start := from + i
		from = start + len(marker)
		if from < len(body) && wordByte(body[from]) {
			continue
		}
		for start > 0 && (body[start-1] == ' ' || body[start-1] == '\t') {
			start--
		}
		if start == 0 || body[start-1] == '\n' {
			return true
		}
	}
}

func wordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

// leadingMediaType returns the media type without parameters or comments.
func leadingMediaType(value string) string {
	value = strings.TrimSpace(value)
	if end := strings.IndexAny(value, "; \t\r\n("); end >= 0 {
		value = value[:end]
	}
	return strings.ToLower(value)
}

func classifyMIME(t, mediaType, disposition, encoding, body, tail string, rejectHTML, rejectBinary bool, depth int) Code {
	if c := classifyPart(mediaType, disposition, encoding, body, rejectHTML, rejectBinary, depth > 0); c != "" {
		return c
	}
	if depth == 4 {
		return ""
	}
	if mediaType == "message/rfc822" || mediaType == "message/global" {
		h, forwarded := partHeader(body, false)
		for _, content := range contentReadings(body, forwarded) {
			if c := classifyMIME(h.contentType, leadingMediaType(h.contentType), h.disposition, h.encoding,
				content, tail, rejectHTML, rejectBinary, depth+1); c != "" {
				return c
			}
		}
		return ""
	}
	if !strings.HasPrefix(mediaType, "multipart/") {
		return ""
	}
	params := mediaParams(t)
	boundary := params["boundary"]
	if boundary == "" || len(boundary) > 70 {
		// Without a trusted boundary, look for part headers in the whole text.
		return scanPartHeaders(body+"\n"+tail, rejectHTML, rejectBinary)
	}
	protocol := ""
	if mediaType == "multipart/signed" {
		switch p := strings.ToLower(strings.TrimSpace(params["protocol"])); p {
		case "application/pgp-signature", "application/pkcs7-signature", "application/x-pkcs7-signature":
			protocol = p
		}
	}
	if tail != "" && protocol != "" && fromMIMEBoundary(body, boundary) == "" {
		// The second part is special. Only bridge the gap when the opening
		// window establishes where counting parts began.
		tail = ""
	}
	n := 0
	var code Code
	check := func(part string) bool {
		n++
		h, content := partHeader(part, false)
		kind := leadingMediaType(h.contentType)
		signature := n == 2 && protocol != "" && protocol == kind
		for _, content := range contentReadings(part, content) {
			code = classifyMIME(h.contentType, kind, h.disposition, h.encoding, content, "", rejectHTML, rejectBinary && !signature, depth+1)
			if code != "" {
				break
			}
		}
		if code == HTML {
			code = HTMLPart
		}
		return code == ""
	}
	// Resume in the tail only at an actual outer delimiter. A payload line in
	// the discarded region must never be treated as an attachment header.
	if eachPart(body, boundary, check) {
		eachPart(fromMIMEBoundary(tail, boundary), boundary, check)
	}
	return code
}

// classifyPart judges one part, or the whole article, by its header fields.
func classifyPart(mediaType, disposition, encoding, body string, rejectHTML, rejectBinary, isPart bool) Code {
	if rejectHTML && mediaType == "text/html" {
		return HTML
	}
	encoding = leadingMediaType(encoding)
	if rejectBinary && binaryMedia(mediaType) && !(isPart && armoredPGP(mediaType, encoding, body)) {
		return BinaryMIME
	}
	// An attachment with a binary encoding needs no filename to be a binary.
	if rejectBinary && leadingMediaType(disposition) == "attachment" && (encoding == "base64" || encoding == "binary") &&
		!strings.HasPrefix(mediaType, "text/") && !strings.HasPrefix(mediaType, "message/") &&
		!strings.HasPrefix(mediaType, "multipart/") {
		return BinaryMIME
	}
	if disposition != "" && rejectHTML && isPart {
		_, params, _ := mime.ParseMediaType(disposition)
		if name := strings.ToLower(params["filename"]); strings.HasSuffix(name, ".html") || strings.HasSuffix(name, ".htm") {
			return HTMLAttachment
		}
	}
	return ""
}

// armoredPGP reports a PGP signature or key part whose content is ASCII armor:
// text, wherever it stands in the article. A part only labelled so is not.
func armoredPGP(mediaType, encoding, body string) bool {
	if mediaType != "application/pgp-signature" && mediaType != "application/pgp-keys" || encoding == "base64" || encoding == "binary" {
		return false
	}
	body = strings.TrimLeft(body, " \t\r\n")
	return strings.HasPrefix(body, "-----BEGIN PGP SIGNATURE-----") || strings.HasPrefix(body, "-----BEGIN PGP PUBLIC KEY BLOCK-----")
}

// eachPart calls check for each part of a multipart body until it returns
// false. It reports whether more parts may follow behind the end of text.
func eachPart(text, boundary string, check func(part string) bool) bool {
	delimiter := "--" + boundary
	start := -1 // Text before the first delimiter is no part.
	for from := 0; ; {
		i := strings.Index(text[from:], delimiter)
		if i < 0 {
			break
		}
		at := from + i
		from = at + len(delimiter)
		if at > 0 && text[at-1] != '\n' {
			continue
		}
		line, _, complete := strings.Cut(text[from:], "\n")
		rest := strings.TrimRight(line, " \t\r")
		last := rest == "--"
		if rest != "" && !last {
			continue
		}
		if start >= 0 && !check(text[start:at]) || last {
			return false
		}
		from += len(line)
		if complete {
			from++
		}
		start = from
	}
	return start < 0 || check(text[start:])
}

type partFields struct {
	contentType, disposition, encoding string
}

// partHeader splits a part into the header fields the filter reads and its
// content. The first of several fields with one name counts. Only an empty line
// ends the header: a line of blanks, or one that is no field, must not hide the
// fields after it. With atDelimiter a line starting with "--" ends it too.
func partHeader(part string, atDelimiter bool) (fields partFields, content string) {
	for part != "" {
		if atDelimiter && strings.HasPrefix(part, "--") {
			break
		}
		var line string
		line, part, _ = strings.Cut(part, "\n")
		if line == "" || line == "\r" {
			break
		}
		name, value, _ := strings.Cut(line, ":")
		var target *string
		switch name = strings.TrimRight(name, " \t"); {
		case strings.EqualFold(name, "Content-Type"):
			target = &fields.contentType
		case strings.EqualFold(name, "Content-Disposition"):
			target = &fields.disposition
		case strings.EqualFold(name, "Content-Transfer-Encoding"):
			target = &fields.encoding
		}
		if target == nil {
			continue
		}
		value, part = unfold(value, part)
		if *target == "" {
			*target = value
		}
	}
	return fields, part
}

// contentReadings returns the content of a part as partHeader found it and, if
// different, as a client reads it that ends the header at the first line of
// blanks, line starting with "--" or line that is no field. Either may show a
// nested part that the other hides.
func contentReadings(part, content string) []string {
	for rest := part; rest != ""; {
		line, next, _ := strings.Cut(rest, "\n")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "--") ||
			line[0] != ' ' && line[0] != '\t' && !strings.Contains(line, ":") {
			if len(rest) > len(content)+len("\r\n") {
				return []string{content, rest}
			}
			break
		}
		rest = next
	}
	return []string{content}
}

// unfold joins value with the folded lines at the start of rest and returns
// what follows them.
func unfold(value, rest string) (string, string) {
	value = strings.TrimSpace(value)
	if rest == "" || rest[0] != ' ' && rest[0] != '\t' {
		return value, rest
	}
	var joined strings.Builder
	joined.WriteString(value)
	for rest != "" && (rest[0] == ' ' || rest[0] == '\t') {
		line, next, _ := strings.Cut(rest, "\n")
		joined.WriteByte(' ')
		joined.WriteString(strings.TrimSpace(line))
		rest = next
	}
	return strings.TrimSpace(joined.String()), rest
}

var (
	mediaParam     = regexp.MustCompile(`^\s*([^\s=;"()]+)\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^";\s]+))\s*(?:\([^()]*\)\s*)*$`)
	mediaParamName = regexp.MustCompile(`(?:^\s*([^\s=;*(]+))|([^\s=;"()]+)\s*(?:\([^()]*\)\s*)*=`)
	quotedPair     = regexp.MustCompile(`\\(.)`)
)

// mediaParams reads Content-Type parameters leniently. A name given twice, in
// RFC 2231 form, or anywhere in text that does not parse as name=value with
// optional trailing comments maps to "": mail clients disagree on its value.
func mediaParams(value string) map[string]string {
	params := make(map[string]string)
	untrust := func(text string) {
		for _, m := range mediaParamName.FindAllStringSubmatch(text, -1) {
			name, _, _ := strings.Cut(strings.ToLower(m[1]+m[2]), "*")
			params[name] = ""
		}
	}
	head, rest, _ := strings.Cut(value, ";")
	if strings.ContainsAny(strings.TrimSpace(head), " \t(\"") {
		untrust(value) // Text follows the media type: trust no parameter.
		return params
	}
	for rest != "" {
		end, quoted := 0, false
		for ; end < len(rest) && (quoted || rest[end] != ';'); end++ {
			if quoted && rest[end] == '\\' {
				end++
			} else if rest[end] == '"' {
				quoted = !quoted
			}
		}
		segment := rest[:min(end, len(rest))]
		rest = rest[min(end+1, len(rest)):]
		m := mediaParam.FindStringSubmatch(segment)
		if m == nil {
			untrust(segment)
			continue
		}
		name, _, extended := strings.Cut(strings.ToLower(m[1]), "*")
		v := m[3]
		if v == "" {
			v = quotedPair.ReplaceAllString(m[2], "$1")
		}
		if _, seen := params[name]; seen || extended {
			v = ""
		}
		params[name] = v
	}
	return params
}

func binaryMedia(mediaType string) bool {
	for _, prefix := range [...]string{"application/", "image/", "audio/", "video/", "model/", "font/"} {
		if strings.HasPrefix(mediaType, prefix) {
			return true
		}
	}
	return false
}

// scanPartHeaders judges every header block with a Content-Type,
// Content-Disposition or Content-Transfer-Encoding line anywhere in text, a
// binary first. Any line starting with "--" may be the unknown delimiter.
func scanPartHeaders(text string, rejectHTML, rejectBinary bool) Code {
	var code Code
	for text != "" {
		line, rest, _ := strings.Cut(text, "\n")
		if len(line) < 8 || !strings.EqualFold(line[:8], "content-") {
			text = rest
			continue
		}
		var h partFields
		h, text = partHeader(text, true)
		switch c := classifyPart(leadingMediaType(h.contentType), h.disposition, h.encoding, text, rejectHTML, rejectBinary, true); {
		case c == BinaryMIME:
			return c
		case c == HTML:
			code = HTMLPart
		case c != "":
			code = c
		}
	}
	return code
}

func fromMIMEBoundary(tail, boundary string) string {
	for tail != "" {
		line, rest, complete := strings.Cut(tail, "\n")
		if delimiter, ok := strings.CutPrefix(line, "--"); ok {
			delimiter = strings.TrimRight(delimiter, " \t\r")
			switch {
			case delimiter == boundary+"--":
				return ""
			case complete && delimiter == boundary:
				return tail
			}
		}
		tail = rest
	}
	return ""
}

// uuData reports whether line can follow a uuencode header: a count of 1 to 63
// bytes, then exactly the characters that encode them, perhaps a checksum, and
// blanks; or a full line of xxencode. A sentence such as "begin 2026 with a form"
// has none behind it.
func uuData(line string) bool {
	line = strings.TrimLeft(line, " \t")
	if line == "" || line[0] <= ' ' || line[0] >= '`' && line[0] != 'h' {
		return false
	}
	need := 61
	if line[0] != 'h' {
		need = 1 + (int(line[0]-' ')+2)/3*4
	}
	if len(line) < need {
		return false
	}
	data, rest := line[1:need], strings.TrimRight(line[need:], " \t\r")
	if line[0] == 'h' {
		return rest == "" && xxLine(data)
	}
	return len(rest) <= 1 && uuLine(data) && uuLine(rest)
}

func xxLine(line string) bool {
	for i := range len(line) {
		if c := line[i]; c != '+' && c != '-' && (c == '_' || !wordByte(c)) {
			return false
		}
	}
	return true
}

func uuLine(line string) bool {
	for i := range len(line) {
		if line[i] < 0x20 || line[i] > 0x60 {
			return false
		}
	}
	return true
}

func base64Line(line string) bool {
	line = strings.TrimSuffix(strings.TrimSuffix(line, "="), "=")
	if len(line) < 59 || len(line) > 76 {
		return false
	}
	for i := range len(line) {
		c := line[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '/') {
			return false
		}
	}
	return true
}
