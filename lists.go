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

type ruleList struct {
	name  string
	dst   *[]string
	regex bool
}

func ruleLists(cfg *Config) []ruleList {
	return []ruleList{
		{"binary_groups", &cfg.BinaryGroupPatterns, true},
		{"bad_paths", &cfg.BadPaths, false},
		{"bad_hosts", &cfg.BadHosts, false},
		{"bad_hosts_central", &cfg.BadHosts, false},
		{"bad_from", &cfg.BadFrom, true},
		{"bad_agents", &cfg.BadAgents, true},
		{"bad_subject", &cfg.BadSubject, true},
		{"bad_body", &cfg.BadBody, true},
		{"bad_url", &cfg.BadURL, true},
		{"bad_url_central", &cfg.BadURL, true},
		{"trusted_paths", &cfg.TrustedPath, true},
		{"trusted_hosts", &cfg.TrustedHost, true},
		{"trusted_from", &cfg.TrustedFrom, true},
		{"trusted_message_ids", &cfg.TrustedMessageID, true},
	}
}

// ListMaxBytes is the maximum size of the text in an individual list.
const ListMaxBytes = maxPatternBytes

// ListNames returns the supported site lists.
func ListNames() []string {
	lists := ruleLists(&Config{})
	names := make([]string, len(lists))
	for i, list := range lists {
		names[i] = list.name
	}
	return names
}

// ReadLists reads the raw contents of the supported files, including comments.
// Missing files are treated as empty. Unreadable lists are reported with the
// readable lists returned alongside the error.
func ReadLists(dir string) (map[string]string, error) {
	result := make(map[string]string)
	var errs []error
	for _, name := range ListNames() {
		path := filepath.Join(dir, name)
		f, err := os.Open(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		data, err := io.ReadAll(io.LimitReader(f, ListMaxBytes+1))
		closeErr := f.Close()
		if err := errors.Join(err, closeErr); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
			continue
		}
		if len(data) > ListMaxBytes {
			errs = append(errs, fmt.Errorf("%s: file exceeds %d bytes", path, ListMaxBytes))
			continue
		}
		result[name] = string(data)
	}
	return result, errors.Join(errs...)
}

// LoadLists reads and applies Cleanfeed-style site lists from dir.
func LoadLists(cfg Config, dir string) (Config, error) {
	lists, err := ReadLists(dir)
	if err != nil {
		return cfg, err
	}
	return applyLists(cfg, lists, dir)
}

// ApplyLists applies the supplied site-list text using the same parser as LoadLists.
func ApplyLists(cfg Config, lists map[string]string) (Config, error) {
	return applyLists(cfg, lists, "")
}

func applyLists(cfg Config, lists map[string]string, dir string) (Config, error) {
	next := cfg
	for _, list := range ruleLists(&next) {
		lines, err := parseList(filepath.Join(dir, list.name), lists[list.name], list.regex)
		if err != nil {
			return cfg, err
		}
		if len(lines) != 0 {
			*list.dst = append(append([]string(nil), *list.dst...), lines...)
		}
	}
	return next, nil
}

func parseList(name, content string, regex bool) ([]string, error) {
	if len(content) > ListMaxBytes {
		return nil, fmt.Errorf("%s: list exceeds %d bytes", name, ListMaxBytes)
	}
	content = strings.TrimPrefix(content, "\ufeff") // Some editors write a byte order mark.
	scanner := bufio.NewScanner(strings.NewReader(content))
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
				return nil, fmt.Errorf("%s:%d: too many entries", name, n)
			}
			if regex {
				if _, err := regexp.Compile(field); err != nil {
					return nil, fmt.Errorf("%s:%d: %w", name, n, err)
				}
			}
			lines = append(lines, field)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return lines, nil
}
