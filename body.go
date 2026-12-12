package cleanfeed

import (
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"regexp"
	"strings"
)

const (
	binaryHead = 256 * 1024
	binaryTail = 16 * 1024
)

var (
	yEncStart = regexp.MustCompile(`(?i)^=ybegin\b`)
	yEncPart  = regexp.MustCompile(`(?i)^=ypart\b`)
	yEncEnd   = regexp.MustCompile(`(?i)^=yend\b`)
	yEncName  = regexp.MustCompile(`(?i)(?:^|[ \t])name[ \t]*=[ \t]*\S`)
	yEncSize  = regexp.MustCompile(`(?i)(?:^|[ \t])size[ \t]*=[ \t]*[0-9]`)
	yEncLine  = regexp.MustCompile(`(?i)(?:^|[ \t])(?:line|part)[ \t]*=[ \t]*[0-9]`)
	uuStart   = regexp.MustCompile(`(?i)^begin[ \t]+[0-7]{3,4}[ \t]+\S`)
)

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
		if c := classifyMIME(a.ContentType, mediaType, a.Disposition, a.TransferEncoding, head, mimeTail, nil, rejectHTML, rejectBinary, 0); c != "" {
			return c
		}
	}
	if !rejectBinary {
		return ""
	}
	text64 := strings.HasPrefix(mediaType, "text/") && strings.EqualFold(strings.TrimSpace(a.TransferEncoding), "base64")
	if text64 {
		return ""
	}
	var seenYEnc, seenYEncMarker bool
	var uu, b64 int
	for _, window := range [2]string{head, tail} {
		uu = 0 // A truncated gap cannot join two runs of uuencoded lines.
		for line := range strings.SplitSeq(window, "\n") {
			line = strings.Trim(line, " \t\r")
			if len(line) == 0 {
				uu = 0
				continue
			}
			if line[0] == '=' {
				switch {
				case yEncStart.MatchString(line):
					seenYEnc = true
					if yEncName.MatchString(line) && yEncSize.MatchString(line) && yEncLine.MatchString(line) {
						return BinaryYEnc
					}
				case yEncEnd.MatchString(line), yEncPart.MatchString(line):
					seenYEncMarker = true
				}
				if seenYEnc && seenYEncMarker {
					return BinaryYEnc
				}
			}
			if (line[0] == 'b' || line[0] == 'B') && uuStart.MatchString(line) {
				return BinaryUU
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

func leadingMediaType(value string) string {
	t, _, _ := strings.Cut(value, ";")
	return strings.ToLower(strings.TrimSpace(t))
}

func classifyMIME(t, mediaType, disposition, encoding, body, tail string, raw io.Reader, rejectHTML, rejectBinary bool, depth int) Code {
	switch {
	case rejectHTML && mediaType == "text/html":
		return HTML
	case rejectBinary && binaryMedia(mediaType):
		return BinaryMIME
	}
	// An attachment with a binary encoding needs no filename to be a binary.
	encoding = strings.ToLower(strings.TrimSpace(encoding))
	if rejectBinary && leadingMediaType(disposition) == "attachment" && (encoding == "base64" || encoding == "binary") &&
		!strings.HasPrefix(mediaType, "text/") && !strings.HasPrefix(mediaType, "message/") &&
		!strings.HasPrefix(mediaType, "multipart/") {
		return BinaryMIME
	}
	if disposition != "" && rejectHTML && depth > 0 {
		_, params, _ := mime.ParseMediaType(disposition)
		if name := strings.ToLower(params["filename"]); strings.HasSuffix(name, ".html") || strings.HasSuffix(name, ".htm") {
			return HTMLAttachment
		}
	}
	if depth == 4 {
		return ""
	}
	if mediaType == "message/rfc822" || mediaType == "message/global" {
		if raw == nil {
			raw = strings.NewReader(body)
		}
		msg, err := mail.ReadMessage(raw)
		if err != nil {
			return ""
		}
		t := msg.Header.Get("Content-Type")
		return classifyMIME(t, leadingMediaType(t), msg.Header.Get("Content-Disposition"), msg.Header.Get("Content-Transfer-Encoding"),
			"", tail, msg.Body, rejectHTML, rejectBinary, depth+1)
	}
	if !strings.HasPrefix(mediaType, "multipart/") {
		return ""
	}
	params := mediaParams(t)
	boundary := params["boundary"]
	if boundary == "" || len(boundary) > 70 {
		// Without a trusted boundary, look for part headers in the whole text.
		if raw != nil {
			data, _ := io.ReadAll(raw)
			return scanPartHeaders(string(data), rejectHTML, rejectBinary)
		}
		return scanPartHeaders(body+"\n"+tail, rejectHTML, rejectBinary)
	}
	protocol := ""
	if mediaType == "multipart/signed" {
		switch p := strings.ToLower(strings.TrimSpace(params["protocol"])); p {
		case "application/pgp-signature", "application/pkcs7-signature", "application/x-pkcs7-signature":
			protocol = p
		}
	}
	if raw == nil {
		raw = strings.NewReader(body)
	}
	if tail != "" && protocol != "" && fromMIMEBoundary(body, boundary) == "" {
		// The second part is special. Only bridge the gap when the opening
		// window establishes where counting parts began.
		tail = ""
	}
	if suffix := fromMIMEBoundary(tail, boundary); suffix != "" {
		// Resume only at an actual outer delimiter. A payload line in the
		// discarded region must never be treated as an attachment header.
		raw = io.MultiReader(raw, strings.NewReader("\r\n"), strings.NewReader(suffix))
	}
	reader := multipart.NewReader(raw, boundary)
	for n := 1; n <= 64; n++ {
		part, err := reader.NextRawPart()
		if err != nil {
			break
		}
		t := part.Header.Get("Content-Type")
		kind := leadingMediaType(t)
		if n == 2 && protocol != "" && protocol == kind {
			continue
		}
		code := classifyMIME(t, kind, part.Header.Get("Content-Disposition"), part.Header.Get("Content-Transfer-Encoding"),
			"", "", part, rejectHTML, rejectBinary, depth+1)
		if code == HTML {
			return HTMLPart
		}
		if code != "" {
			return code
		}
	}
	return ""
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

// scanPartHeaders reports a Content-Type line of a binary or HTML media type
// anywhere in text, a binary first.
func scanPartHeaders(text string, rejectHTML, rejectBinary bool) Code {
	var code Code
	for line := range strings.SplitSeq(text, "\n") {
		if len(line) < 13 || !strings.EqualFold(line[:13], "content-type:") {
			continue
		}
		switch media := leadingMediaType(line[13:]); {
		case rejectBinary && binaryMedia(media):
			return BinaryMIME
		case rejectHTML && media == "text/html":
			code = HTMLPart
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
