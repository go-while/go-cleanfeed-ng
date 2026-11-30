# go-cleanfeed-ng

`github.com/go-while/go-cleanfeed-ng` is an in-process Go filter for Usenet article intake. It borrows a caller's parsed article for a single synchronous check and returns stable Cleanfeed reason codes.

```go
import "github.com/go-while/go-cleanfeed-ng"

cfg := cleanfeed.DefaultConfig()
filter, err := cleanfeed.New(cfg)
if err != nil {
    return err
}
decision := filter.Check(cleanfeed.Article{
    MessageID: "<123@example.invalid>",
    Newsgroups: "comp.test",
    Body: "An example article.",
})
```

The initial policy supports external deny lists, group exclusions and Followup-To counts, HTML and misplaced binary checks, bounded Base64 text and URL matching, Path structure audit, and bounded body and poster/group repeat detection. Repeat checks audit by default. Shared-injector repeat detection always audits. The library stores only bounded hashes and counters. High-cardinality traffic can evict an entry before its age would normally expire.

Optional lists can be loaded with `LoadLists`; see the supported filenames in [lists.go](lists.go). Host and Path lists contain literal values. Other lists use Go regular expressions. For regex lists, each line is a whole pattern and lines beginning with `#` are comments. Literal lists accept whitespace-separated values and inline comments. Blank lines are ignored. Unsupported patterns report their filename and line. A caller can build a new filter before publishing it to concurrent callers.

The behavioral references are [Cleanfeed-ng 2026.10.1](https://github.com/infybofh/cleanfeed-ng/tree/4e0ee702952e506cfaa41e769f14b07f11455b1b) and the [detached MIME signature fix](https://github.com/go-while/cleanfeed-ng/commit/282bf3d7480b34fef5b5d5efc7ff4cd068eac55c). This is an independently implemented subset. Legacy bot signatures and scoring, PHL/PHR/FSL, INN control/cancel and reload hooks, executable Perl configuration, persistent EMP state, and INN reports are outside this version. URL list hits are direct policy refusals in this version. Body fingerprints compare exact body text within the size cap. The initial media exceptions cover common legacy groups. Add site-specific binary groups in `binary_groups`, one Go expression per line.

## go-pugleaf

In Admin → CFG, each intake has its own setting and starts off by default. Lists live under `<data>/cfg/cleanfeed/`. To reload edited lists, disable the setting, wait for the process to log that it is disabled, then re-enable it. Allow about 15 seconds for a running process to pick up a change. NNTP adds `+CF` to its initial greeting while its filter is active.

A refusal can advance an archive import, fetch, or transfer checkpoint. To recover refused archive articles, disable filtering for that intake and replay the relevant input or range from the sender. For streaming transfer, account for its sender-side finished-ID cache. The mbox importer's database-free dry run applies its parser checks only. Its `-reimport` option can reopen an input recorded as done after filtering is disabled.
