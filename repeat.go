package cleanfeed

import (
	"encoding/binary"
	"hash/maphash"
	"mime"
	"slices"
	"strings"
	"sync"
	"time"
)

type repeatState struct {
	mu                           sync.Mutex
	seed                         maphash.Seed
	body, phn, seenBody, seenPHN recent
}

func newRepeatState(n int, limits Thresholds) *repeatState {
	s := &repeatState{seed: maphash.MakeSeed()}
	if limits.RepeatBody > 0 {
		s.body, s.seenBody = newRecent(n), newRecent(n)
	}
	if limits.RepeatPoster > 0 {
		s.phn, s.seenPHN = newRecent(n), newRecent(n)
	}
	return s
}

func (s *repeatState) check(a Article, injector, host, account string, limits Thresholds, override *poster) (Code, bool) {
	key := uint64(0)
	if a.MessageID != "" {
		key = maphash.String(s.seed, a.MessageID)
	}
	var body uint64
	if limits.RepeatBody > 0 && a.References == "" && len(a.Body) >= 9 && len(a.Body) <= binaryHead {
		body = maphash.String(s.seed, a.Body)
	}
	var phn uint64
	var weak bool
	if limits.RepeatPoster > 0 &&
		(override != nil && override.identity != "" || injector != "" || host != "" || account != "") {
		groups := a.Newsgroups
		if strings.IndexAny(groups, ", \t\r\n") >= 0 {
			list := strings.FieldsFunc(groups, groupSeparator)
			slices.Sort(list)
			groups = strings.Join(slices.Compact(list), ",")
		}
		var h maphash.Hash
		h.SetSeed(s.seed)
		h.WriteString(strings.ToLower(injector))
		source, identity := "injector", ""
		switch {
		case override != nil:
			source, identity, weak = override.source, override.identity, override.weak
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
	if body != 0 && s.countsOver(&s.body, &s.seenBody, key, body, now, limits.RepeatBody, MaxBodyRepeatCutoff+1, 7200) {
		return RepeatBody, false
	}
	if phn != 0 && s.countsOver(&s.phn, &s.seenPHN, key, phn, now, limits.RepeatPoster, MaxPosterRepeatCutoff+1, 1800) {
		return RepeatPHN, weak
	}
	return "", false
}

func (s *repeatState) countsOver(table, offers *recent, id, fingerprint uint64, now int64, limit int, ceiling uint16, interval int64) bool {
	if id == 0 {
		return int(table.add(fingerprint, now, ceiling, interval)) > limit
	}
	// A repeated offer skips counting only when the input to this detector
	// is identical. A correction can therefore change one decision without
	// adding another hit to the other detector.
	var data [16]byte
	binary.LittleEndian.PutUint64(data[:8], id)
	binary.LittleEndian.PutUint64(data[8:], fingerprint)
	key := maphash.Bytes(s.seed, data[:])
	if seen := offers.get(key); seen != nil && now-seen.at < 3600 {
		return seen.count != 0
	}
	over := int(table.add(fingerprint, now, ceiling, interval)) > limit
	seen := offers.getOrInsert(key)
	seen.at, seen.count = now, 0
	if over {
		seen.count = 1
	}
	return over
}

type recentEntry struct {
	key        uint64
	at         int64
	prev, next uint32
	count      uint16
}

// recent stores a fixed number of entries and evicts the least recently
// updated key. The links are one-based indexes, with zero meaning no link.
type recent struct {
	lookup               map[uint64]uint32
	slots                []recentEntry
	used, oldest, newest uint32
}

func newRecent(n int) recent {
	return recent{lookup: make(map[uint64]uint32), slots: make([]recentEntry, n)}
}

func (r *recent) get(key uint64) *recentEntry {
	if pos := r.lookup[key]; pos != 0 {
		return &r.slots[pos-1]
	}
	return nil
}

func (r *recent) getOrInsert(key uint64) *recentEntry {
	if pos := r.lookup[key]; pos != 0 {
		r.touch(pos)
		return &r.slots[pos-1]
	}
	var pos uint32
	if r.used < uint32(len(r.slots)) {
		r.used++
		pos = r.used
		r.append(pos)
	} else {
		pos = r.oldest
		delete(r.lookup, r.slots[pos-1].key)
		r.touch(pos)
	}
	entry := &r.slots[pos-1]
	entry.key, entry.at, entry.count = key, 0, 0
	r.lookup[key] = pos
	return entry
}

func (r *recent) touch(pos uint32) {
	if pos == r.newest {
		return
	}
	v := &r.slots[pos-1]
	if v.prev != 0 {
		r.slots[v.prev-1].next = v.next
	} else {
		r.oldest = v.next
	}
	r.slots[v.next-1].prev = v.prev
	r.append(pos)
}

func (r *recent) append(pos uint32) {
	if r.newest != 0 {
		r.slots[r.newest-1].next = pos
	} else {
		r.oldest = pos
	}
	v := &r.slots[pos-1]
	v.prev, v.next = r.newest, 0
	r.newest = pos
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
	injector, params := injectionInfo(a.InjectionInfo)
	account = params["posting-account"]
	if v := params["posting-host"]; v != "" {
		host = v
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

func injectionInfo(value string) (string, map[string]string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	name, params, err := mime.ParseMediaType(value)
	if err != nil {
		return "", nil
	}
	return name, params
}
