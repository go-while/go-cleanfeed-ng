# go-cleanfeed-ng

An importable Go filter for Usenet article intake. In go-pugleaf it is **off by default**. Enabling it applies built-in rules for misplaced binaries, HTML, and excessive followup targets. It also counts suspicious repeats and malformed Path separators for audit. To block the text of a spam campaign, a sender, or a URL, supply site lists.

## What enabling it does with an empty list directory

| Check | What happens with the defaults |
| --- | --- |
| Misplaced binary | Refuses recognized binary MIME payloads, yEnc, uuencode, and raw Base64 candidates in groups that disallow binaries. Any line that starts with `=ybegin` is yEnc, wherever it stands in the body. A `begin` line counts as uuencode when a line of uuencoded data or a full line of xxencoded data follows it; four full uuencoded lines count without one. The raw Base64 check looks for more than 150 Base64-like lines in the scan window. Every group in `Newsgroups` must permit binaries for the binary exception to apply. Built in are, among others, `alt.binaries.*`, `comp.binaries.*` and groups of any hierarchy with `binaries` or `bin` as a later part of the name, such as `de.alt.binaries.test` (`BinaryGroupPatterns`), but no discussion groups (`*.d`) and not `alt.chello.*` (`TextGroupPatterns`). |
| HTML | Refuses top-level HTML or a multipart HTML part outside the applicable allowed hierarchies. Top-level HTML is allowed in `relcom.*` and `microsoft.*`. Multipart HTML is allowed in `pgsql.*`, `relcom.*`, and `gmane.*`. All destinations must qualify for the exception. |
| Followup targets | Refuses more than 14 entries in `Followup-To`, using `Newsgroups` when that header is absent or empty. `Followup-To: poster` counts as no group. Go-pugleaf's own intake limits also apply. |
| Malformed Path separators | Audits a leading or trailing `!` or a run of three or more. A valid `!!` between hops is accepted by this check. |
| Repeated body | Audits when the recent count for an identical body exceeds five. This check covers bodies of 9 bytes through 256 KiB and skips articles with `References`. |
| Repeated poster and destinations | Audits when the recent count for a posting identity and the same Newsgroups list exceeds 150. It prefers an `Injection-Info` posting account, then a posting host. With only a shared injector identity, a match is always audit-only. |

The filter skips all its checks when every destination in both `Newsgroups` and the effective `Followup-To` is under `mailing.*` or `linux.*`. For a control message (a caller that sets `Article.Control`), it applies only the host and Path deny lists and the Path audit, as Cleanfeed does. Set `Control` only for articles your intake handles as control messages.

MIME checks exempt the recognized detached PGP or S/MIME signature in the second part of a matching `multipart/signed` message. Raw binary checks still inspect that body. A PGP signature or public key part in ASCII armor is text at any depth. The exemption needs `protocol` and `boundary` given once, not in RFC 2231 form, and not next to a parameter that does not parse. Without a trusted boundary, the filter looks for a binary or HTML `Content-Type` line anywhere in the body. An attachment with a Base64 or binary encoding is a binary even without a filename. The lines of a top-level Base64-encoded `text/*` body do not count as raw Base64; yEnc and uuencode in it still do. The uuencode and raw Base64 scans of large articles use the first 256 KiB and the last 16 KiB. MIME inspection follows forwarded messages and multipart boundaries. When a large body is split, the MIME parser resumes at a matching outer boundary in the tail.

Repeat counters decay with processing time. Each enabled detector uses one table for counts and a second for recent offers, each capped at 8,192 entries by default. The recent-offer table prevents an identical retry from incrementing a detector while its Message-ID and detector input are still tracked. Each bounded table evicts its least recently updated entry. A restart or a disable and re-enable clears the history. Go callers can set `RejectRepeats` to enforce repeat rules for exact bodies and strong posting identities. Go-pugleaf defaults to audit and lets admins enable rejection.

An ordinary plain-text post advertising an unsolicited service can pass all the built-in checks. Put a matching expression in `bad_subject`, `bad_body`, or `bad_url` to refuse that campaign. A repeat audit in go-pugleaf counts the match and still lets the article continue.

## What you can add with site lists

The go-pugleaf Cleanfeed tab edits these lists. Before the first save, the editor reads them from `<data>/cfg/cleanfeed/`. Missing files are treated as empty.

| File | What it matches or changes |
| --- | --- |
| `bad_paths` | Refuses a literal Path hop. |
| `bad_hosts`, `bad_hosts_central` | Refuses a literal posting host or inferred injector. |
| `bad_from`, `bad_subject` | Refuses a matching From or Subject header. With site policy configured, the `bad_from` list also checks Reply-To and Sender. |
| `bad_agents` | Refuses a posting program by its name and version, as the caller gives them in `Article.UserAgent` (from `User-Agent`, `X-Newsreader` and the like, one per line). Each line is matched on its own. There are no built-in entries; an article that names no program passes. The Perl filter has no such list. |
| `bad_body` | Refuses a match in the first 64 KiB of the body. For top-level Base64 text, the filter checks a bounded decoded prefix. |
| `bad_url`, `bad_url_central` | Refuses a matching URL found in the same body prefix. The Perl filter only adds points for a match, and only when its scoring filter is on: leave the lists empty when you move the settings of a site that has it off. The filter recognizes `http://`, `https://`, `ftp://`, and `www.`. |
| `binary_groups` | Adds group patterns where binaries are allowed. It cannot open a group that `TextGroupPatterns` names (`*.d`, `alt.chello.*`). |
| `trusted_paths`, `trusted_hosts`, `trusted_from`, `trusted_message_ids` | Go callers can set `TrustedBypassContent` so a match skips From, program, Subject, body, and URL deny lists. The option is off by default. |

Host and Path deny lists use case-insensitive literal values separated by whitespace. They accept inline `#` comments. Regex lists use one case-insensitive Go regular expression per line. Spaces and `#` within a pattern are preserved. A regex line starting with `#` is a comment. An empty alternative (`offer|`, `cheap||pills`) is dropped, since it would match every article. Invalid or unsupported expressions are reported with the filename and line number.

A `bad_subject` file containing the following line refuses subjects such as `Exclusive campaign #2026`, ignoring case.

```text
^exclusive campaign #[0-9]{4}$
```

## What this version cannot do

- **Run the Perl spam heuristics.** It has no built-in catalog of legacy bot signatures or weighted spam scoring. One site-list match can refuse an article by itself. It cannot combine several weak signals into a spam score or find near-duplicate bodies.
- **Emulate the other repeat filters.** It lacks the Perl posting-host plus line count (PHL), posting-host in high-risk groups (PHR), and From or Sender plus Subject and line count (FSL) checks. Its two repeat checks keep their state in memory within one filter instance.
- **Run as an INN Perl filter.** There are no INN control or cancel rules, Supersedes thresholds, INN reload hooks, INN reports, or executable `cleanfeed.local` support. Existing list files can be reused where their expressions are compatible with Go. Selected site rules can be expressed as guarded Go regular expressions.

The behavioral references are [Cleanfeed-ng 2026.10.1](https://github.com/infybofh/cleanfeed-ng/tree/4e0ee702952e506cfaa41e769f14b07f11455b1b) and its integration branch at [1385eaf](https://github.com/infybofh/cleanfeed-ng/tree/1385eaf1cf7329f2c0e9ce789b4f369abcc8a49f) (2026-12-18).

## Using it in go-pugleaf

Go to **Admin → Cleanfeed** and enable the intake you want. There are separate settings for the NNTP server (`POST`, `IHAVE`, and `TAKETHIS`, including traffic from `nntp-transfer` at the receiver), web posts, mbox-importer, and pugleaf-fetcher. The NNTP greeting adds `+CF` while the filter is active.

The tab also controls which rules run, the followup and Base64 limits, repeat cutoffs and history size, the allowed or excluded groups, and all of the site lists. Set **Raw Base64 line limit** to zero to disable that heuristic. Cleanfeed-ng counts these lines in CRLF articles since 2026.12.2-gw, so a profile for that or a later release keeps the default of 150. Binary MIME, yEnc, and uuencode continue to follow the binary policy. Saves validate the complete policy before updating the database. After the first save, the database supplies the policy and lists for all four intakes. Allow about 15 seconds for the running processes to apply changes. A changed policy resets each affected process’s in-memory repeat counts. Go-pugleaf applies refusals before storage and logs audit and rejection totals.

To install a site profile, open **Load a policy profile**, paste a JSON object with `Policy` (a Go `Config`) and `Lists` (the list names and their file contents), and select **Load into form**. The preview keeps the current intake switches. Select **Save Cleanfeed settings** to persist it. Rules and group selectors under `Policy.Legacy` are editable from **Site policy**, alongside the main limits and lists. The filters compile expressions before applying a settings revision.

The profile format can carry the crosspost limits of a Perl site, guarded subject and body rules in place of its local hooks, its sender and subject deny lists, and the PHN cutoff and exceptions. PHN uses the strongest available posting identity and treats shared injectors as audit-only. The moderated-group exception uses the NNTP intake's existing group lookup. The importer and fetcher share the same exception through a periodically refreshed list of moderated destinations. Web posting already refuses posts addressed to moderated groups. Repeat history starts empty in each running process and is bounded by the configured table size.

A refusal can advance an archive import, fetch, or transfer checkpoint. To recover refused articles, disable filtering for that intake and replay the relevant input or range. For `nntp-transfer`, account for the sender's finished-ID cache. The mbox importer can reopen inputs marked done in its tracking database with `-reimport`. Its database-free `-dry-run` runs the importer checks without applying Cleanfeed.

## Importing the Go package

Create the filter once and reuse it for each parsed article. `Check` is synchronous and safe to call concurrently. An empty `Reject` means the caller can continue intake. `Audit` reports the first audit match and `Reject` reports the first refusal. Both use stable `CF-*` codes. The filter retains no article strings.

```go
package main

import (
	"fmt"
	"log"

	"github.com/go-while/go-cleanfeed-ng"
)

func main() {
	cfg := cleanfeed.DefaultConfig()
	cfg.BadSubject = []string{`^exclusive campaign #[0-9]{4}$`}
	filter, err := cleanfeed.New(cfg)
	if err != nil {
		log.Fatal(err)
	}

	decision := filter.Check(cleanfeed.Article{
		MessageID:  "<123@example.invalid>",
		Newsgroups: "comp.test",
		Subject:    "Exclusive campaign #2026",
		Body:       "An example article.",
	})
	fmt.Println(decision.Reject) // CF-BAD-SUBJECT
}
```

## License

The Artistic License, like Cleanfeed itself; see `LICENSE`, and `NOTICE` for the authors of Cleanfeed.
