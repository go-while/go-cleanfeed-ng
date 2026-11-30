package cleanfeed

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// LoadLists reads the supported Cleanfeed-style list files from dir. Missing
// files are empty. Each non-comment line is a literal or a Go regular
// expression according to the file type. A bad file leaves cfg untouched.
func LoadLists(cfg Config, dir string) (Config, error) {
	next := cfg
	for _, list := range []struct {
		name  string
		dst   *[]string
		regex bool
	}{
		{"binary_groups", &next.BinaryGroupPatterns, true},
		{"bad_paths", &next.BadPaths, false},
		{"bad_hosts", &next.BadHosts, false},
		{"bad_hosts_central", &next.BadHosts, false},
		{"bad_from", &next.BadFrom, true},
		{"bad_subject", &next.BadSubject, true},
		{"bad_body", &next.BadBody, true},
		{"bad_url", &next.BadURL, true},
		{"bad_url_central", &next.BadURL, true},
		{"trusted_paths", &next.TrustedPath, true},
		{"trusted_hosts", &next.TrustedHost, true},
		{"trusted_from", &next.TrustedFrom, true},
		{"trusted_message_ids", &next.TrustedMessageID, true},
	} {
		lines, err := readList(filepath.Join(dir, list.name), list.regex)
		if err != nil {
			return cfg, err
		}
		if len(lines) != 0 {
			*list.dst = append(append([]string(nil), *list.dst...), lines...)
		}
	}
	return next, nil
}

func readList(path string, regex bool) ([]string, error) {
	file, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()

	limited := &io.LimitedReader{R: file, N: maxPatternBytes + 1}
	scanner := bufio.NewScanner(limited)
	var lines []string
	for n := 1; scanner.Scan(); n++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := []string{line}
		if !regex {
			line, _, _ = strings.Cut(line, "#")
			fields = strings.Fields(line)
		}
		for _, field := range fields {
			if len(lines) == maxListEntries {
				return nil, fmt.Errorf("%s:%d: too many entries", path, n)
			}
			if regex {
				if _, err := regexp.Compile(field); err != nil {
					return nil, fmt.Errorf("%s:%d: %w", path, n, err)
				}
			}
			lines = append(lines, field)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if limited.N == 0 {
		return nil, fmt.Errorf("%s: file exceeds %d bytes", path, maxPatternBytes)
	}
	return lines, nil
}
