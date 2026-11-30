package cleanfeed

import (
	"hash/maphash"
	"mime"
	"slices"
	"strings"
	"sync"
	"time"
)

type repeatState struct {
	mu              sync.Mutex
	seed            maphash.Seed
	body, phn, seen recent
}

func newRepeatState(n int) *repeatState {
	return &repeatState{
		seed: maphash.MakeSeed(),
		body: newRecent(n), phn: newRecent(n), seen: newRecent(n),
	}
}

func (s *repeatState) check(a Article, injector, host, account string) (Code, bool) {
	key := uint64(0)
	if a.MessageID != "" {
		key = maphash.String(s.seed, a.MessageID)
	}
	var body uint64
	if a.References == "" && len(a.Body) >= 9 && len(a.Body) <= binaryHead {
		body = maphash.String(s.seed, a.Body)
	}
	var phn uint64
	var weak bool
	if injector != "" || host != "" || account != "" {
		groups := a.Newsgroups
		if strings.Contains(groups, ",") {
			list := strings.FieldsFunc(groups, groupSeparator)
			slices.Sort(list)
			groups = strings.Join(slices.Compact(list), ",")
		}
		var h maphash.Hash
		h.SetSeed(s.seed)
		h.WriteString(strings.ToLower(injector))
		source, identity := "injector", ""
		switch {
		case account != "":
			source, identity = "account", account
		case host != "":
			source, identity = "host", strings.ToLower(host)
		default:
			weak = true
		}
		h.WriteByte(0)
		h.WriteString(source)
		h.WriteByte(0)
		h.WriteString(identity)
		h.WriteByte(0)
		h.WriteString(groups)
		phn = h.Sum64()
	}
	now := time.Now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	if key != 0 {
		if v := s.seen.get(key); v != nil && now-v.at < 3600 {
			switch v.count {
			case 1:
				return RepeatBody, false
			case 2:
				return RepeatPHN, false
			case 3:
				return RepeatPHN, true
			}
			return "", false
		}
	}
	code := Code("")
	status := uint16(0)
	if body != 0 && s.body.add(body, now, 85, 7200) > 5 {
		code, status, weak = RepeatBody, 1, false
	} else if phn != 0 && s.phn.add(phn, now, 200, 1800) > 150 {
		code, status = RepeatPHN, 2
		if weak {
			status = 3
		}
	}
	if key != 0 {
		v := s.seen.getOrInsert(key)
		v.at, v.count = now, status
	}
	return code, weak
}

type recentEntry struct {
	key   uint64
	at    int64
	count uint16
}

// recent maps a hash to a fixed-size FIFO slot. Entries age on access;
// eviction and update require bounded work even with all-new identities.
type recent struct {
	lookup map[uint64]int
	slots  []recentEntry
	next   int
}

func newRecent(n int) recent {
	return recent{lookup: make(map[uint64]int), slots: make([]recentEntry, n)}
}

func (r *recent) get(key uint64) *recentEntry {
	if pos, ok := r.lookup[key]; ok {
		return &r.slots[pos]
	}
	return nil
}

func (r *recent) getOrInsert(key uint64) *recentEntry {
	if v := r.get(key); v != nil {
		return v
	}
	pos := r.next
	r.next++
	if r.next == len(r.slots) {
		r.next = 0
	}
	entry := &r.slots[pos]
	if entry.key != 0 {
		delete(r.lookup, entry.key)
	}
	*entry = recentEntry{key: key}
	r.lookup[key] = pos
	return entry
}

func (r *recent) add(key uint64, now int64, ceiling uint16, interval int64) uint16 {
	v := r.getOrInsert(key)
	elapsed := now - v.at
	for v.count != 0 {
		count, scale := int64(v.count), int64(ceiling)+1
		step := interval - count*count*interval/(scale*scale)
		if elapsed <= step {
			break
		}
		elapsed -= step
		v.count--
	}
	v.count = min(v.count+1, ceiling)
	v.at = now
	return v.count
}

func postingIdentity(a Article) (injector, host, account string) {
	host = strings.TrimSpace(a.PostingHost)
	if info := strings.TrimSpace(a.InjectionInfo); info != "" {
		if name, params, err := mime.ParseMediaType(info); err == nil {
			injector, account = name, params["posting-account"]
			if v := params["posting-host"]; v != "" {
				host = v
			}
		}
	}
	if injector == "" && a.Path != "" {
		injector, _, _ = strings.Cut(a.Path, "!")
	}
	if host == "" {
		for token := range strings.SplitSeq(a.Path, "!") {
			if len(token) > len(".POSTED.") && strings.EqualFold(token[:len(".POSTED.")], ".POSTED.") {
				host = token[len(".POSTED."):]
				break
			}
		}
	}
	return injector, host, account
}
