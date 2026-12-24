package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	capabilities "github.com/worldwideagent/wwaa/implementations/go"
	"github.com/worldwideagent/wwaa/implementations/go/conformance"
	"github.com/worldwideagent/wwaa/implementations/go/discovery"
	"github.com/worldwideagent/wwaa/implementations/go/evidence"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"os"
	"path/filepath"
	"slices"
	"time"
)

func marshal(v any) ([]byte, error) {
	return json.Marshal(v)
}
func output(v any) {
	b, e := marshal(v)
	if e != nil {
		fmt.Println(`{"error":"OUTPUT"}`)
		os.Exit(2)
	}
	fmt.Println(string(b))
}
func main() {
	v, e := run(os.Args[1:])
	if e != nil {
		output(map[string]any{"error": e.Error(), "details": v})
		if e.Error() == "UNRESOLVED" || e.Error() == "NO_MATCH" {
			os.Exit(1)
		}
		os.Exit(2)
	}
	output(v)
}
func load(path string, dst any) error {
	b, e := file(path, budget)
	if e != nil {
		return e
	}
	return wire.Exact(b, dst)
}
func now() uint64 { return uint64(time.Now().Unix()) }
func run(a []string) (any, error) {
	if len(a) == 1 && a[0] == "capabilities" {
		return wire.Raw(capabilities.JSON), nil
	}
	if len(a) == 2 && a[0] == "negotiate" {
		var req struct {
			Local    []string `json:"local"`
			Remote   []string `json:"remote"`
			Required []string `json:"required"`
		}
		if e := load(a[1], &req); e != nil {
			return nil, e
		}
		p, e := wire.Negotiate(req.Local, req.Remote, req.Required)
		if e != nil {
			return nil, e
		}
		return map[string]string{"profile": p}, nil
	}
	if len(a) >= 2 && a[0] == "discover" {
		return discover(a[1:])
	}
	if len(a) >= 2 && len(a) <= 3 && a[0] == "conformance" && a[1] == "run" {
		if len(a) == 2 {
			return conformance.Run(conformance.Published())
		}
		b, e := file(a[2], budget)
		if e != nil {
			return nil, e
		}
		return conformance.Run(b)
	}
	if len(a) == 3 && a[0] == "evidence" && a[1] == "examine" {
		var h evidence.History
		if e := load(a[2], &h); e != nil {
			return nil, e
		}
		return h.Examine(now())
	}
	if len(a) >= 3 && a[0] == "manifest" {
		b, e := file(a[2], budget)
		if e != nil {
			return nil, e
		}
		m, e := wire.ReadManifest(b)
		if e != nil {
			return nil, e
		}
		if a[1] == "publish" && len(a) == 4 {
			return nil, publish(b, a[3])
		}
		if a[1] == "validate" && len(a) <= 4 {
			status := "STRUCTURE_ONLY"
			if len(a) == 4 {
				var p wire.Pins
				if e := load(a[3], &p); e != nil {
					return nil, e
				}
				for _, x := range m.Catalog {
					if _, e = wire.Verify(x, p, now()); e != nil {
						return nil, e
					}
				}
				status = "RECORD_SIGNATURES_CHECKED"
			}
			return map[string]any{"status": status, "records": len(m.Catalog)}, nil
		}
	}
	return nil, wire.Err("USAGE")
}

const stateLimit = 32 << 20

// candidateLimit is a local output cap. It is not a profile constant.
const candidateLimit = 128

var syncDirectory = syncDir

func save(path string, j *discovery.Journal, init bool) error {
	b, e := j.Save()
	if e != nil || len(b) > stateLimit {
		return wire.Err("STATE_CAPACITY")
	}
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".journal-*")
	if e != nil {
		return wire.Err("STATE_CREATE")
	}
	tmpName := f.Name()
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = os.Remove(tmpName)
		}
	}()
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil || closeErr != nil {
		return wire.Err("STATE_WRITE")
	}
	if init {
		if e = os.Link(tmpName, path); e != nil {
			return wire.Err("STATE_INSTALL")
		}
		removeTmp = false
		if e = os.Remove(tmpName); e != nil {
			return wire.Err("STATE_INSTALL")
		}
	} else {
		if e = os.Rename(tmpName, path); e != nil {
			return wire.Err("STATE_INSTALL")
		}
		removeTmp = false
	}
	if syncDirectory(dir) != nil {
		return wire.Err("STATE_SYNC")
	}
	return nil
}

func pinsPath(path string) string {
	return filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".pins")
}

func loadPins(path string) (wire.Pins, bool, error) {
	p := pinsPath(path)
	if _, err := os.Lstat(p); os.IsNotExist(err) {
		return nil, false, nil
	}
	b, err := file(p, stateLimit)
	if err != nil {
		return nil, false, wire.Err("STATE_PINS")
	}
	var pins wire.Pins
	if err := wire.Exact(b, &pins); err != nil {
		return nil, false, wire.Err("STATE_PINS")
	}
	return pins, true, nil
}

func removePins(path string) error {
	p := pinsPath(path)
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return wire.Err("STATE_INSTALL")
	}
	if syncDirectory(filepath.Dir(p)) != nil {
		return wire.Err("STATE_SYNC")
	}
	return nil
}

func savePins(path string, pins wire.Pins) error {
	b, e := wire.Canon(pins)
	if e != nil || len(b) > stateLimit {
		return wire.Err("STATE_CAPACITY")
	}
	p := pinsPath(path)
	dir := filepath.Dir(p)
	f, e := os.CreateTemp(dir, ".pins-*")
	if e != nil {
		return wire.Err("STATE_CREATE")
	}
	tmpName := f.Name()
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = os.Remove(tmpName)
		}
	}()
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil || closeErr != nil {
		return wire.Err("STATE_WRITE")
	}
	if e = os.Rename(tmpName, p); e != nil {
		return wire.Err("STATE_INSTALL")
	}
	removeTmp = false
	if syncDirectory(dir) != nil {
		return wire.Err("STATE_SYNC")
	}
	return nil
}

var pinPublicEncoding = base64.RawURLEncoding.Strict()

func validPinPublic(pub string) bool {
	pk, err := pinPublicEncoding.DecodeString(pub)
	return err == nil && len(pk) == ed25519.PublicKeySize && pinPublicEncoding.EncodeToString(pk) == pub
}

// pinsAcceptMore reports whether newPins.Verify accepts any (key, sequence, public key)
// that oldPins.Verify did not accept.
func pinsAcceptMore(oldPins, newPins wire.Pins) bool {
	seenKeys := make(map[wire.Key]bool, len(newPins))
	for _, np := range newPins {
		if !np.Key.Valid() || seenKeys[np.Key] {
			continue
		}
		seenKeys[np.Key] = true
		points := make([]uint64, 0, 2*(len(oldPins)+len(newPins)))
		addPoints := func(ps wire.Pins) {
			for _, v := range ps {
				if v.Key != np.Key || v.First == 0 || v.First > v.Last || v.First > wire.Max {
					continue
				}
				hi := min(v.Last, wire.Max)
				points = append(points, v.First)
				if hi < wire.Max {
					points = append(points, hi+1)
				}
			}
		}
		addPoints(oldPins)
		addPoints(newPins)
		slices.Sort(points)
		points = slices.Compact(points)
		for _, seq := range points {
			newPin, newErr := newPins.At(np.Key, seq)
			if newErr != nil || !validPinPublic(newPin.Public) {
				continue
			}
			oldPin, oldErr := oldPins.At(np.Key, seq)
			if oldErr != nil || oldPin.Public != newPin.Public {
				return true
			}
		}
	}
	return false
}

type coverage struct {
	Source string   `json:"source"`
	Status string   `json:"status"`
	Bytes  int      `json:"bytes"`
	Issues []string `json:"issues"`
}
type response struct {
	Coverage  []coverage         `json:"coverage"`
	Truncated bool               `json:"truncated"`
	Cache     discovery.Snapshot `json:"cache"`
	Selection discovery.Result   `json:"selection"`
}

type fetchedSource struct {
	source   string
	coverage coverage
	data     []byte
	ok       bool
}

func discover(args []string) (any, error) {
	var init, allSources bool
	for len(args) > 0 {
		switch args[0] {
		case "--init":
			if init {
				return nil, wire.Err("USAGE")
			}
			init = true
			args = args[1:]
		case "--all-sources":
			if allSources {
				return nil, wire.Err("USAGE")
			}
			allSources = true
			args = args[1:]
		default:
			goto parsed
		}
	}
parsed:
	if len(args) < 2 || len(args) > 10 || (allSources && len(args) < 3) {
		return nil, wire.Err("USAGE")
	}
	var q discovery.Request
	if e := load(args[0], &q); e != nil {
		return nil, e
	}
	if e := q.Validate(); e != nil {
		return nil, e
	}
	path := args[1]

	var out response
	left := budget
	partial := false
	fetched := make([]fetchedSource, 0, len(args[2:]))
	for _, source := range args[2:] {
		c := coverage{Source: source, Status: "unsearched"}
		if left == 0 {
			out.Truncated = true
			partial = true
			fetched = append(fetched, fetchedSource{source: source, coverage: c})
			continue
		}
		b, e := fetch(source, left)
		if e != nil {
			c.Status = "unreachable"
			partial = true
			if e.Error() == "BYTE_LIMIT" || e.Error() == "READ" {
				c.Status = "incomplete"
				left = 0
				out.Truncated = true
			}
			fetched = append(fetched, fetchedSource{source: source, coverage: c})
			continue
		}
		c.Status = "searched"
		c.Bytes = len(b)
		left -= len(b)
		fetched = append(fetched, fetchedSource{source: source, coverage: c, data: b, ok: true})
	}

	unlock, e := lockStore(path)
	if e != nil {
		return nil, e
	}
	unlocked := false
	defer func() {
		if !unlocked {
			_ = unlock()
		}
	}()

	j := new(discovery.Journal)
	widened := false
	narrowed := false
	if !init {
		b, e := file(path, stateLimit)
		if e != nil {
			return nil, e
		}
		j, e = discovery.Restore(b, q.Pins)
		if e != nil {
			return nil, e
		}
		prevPins, hasPins, e := loadPins(path)
		if e != nil {
			return nil, e
		}
		if !hasPins || pinsAcceptMore(prevPins, q.Pins) {
			j.NoteKeyAccepted()
			widened = true
		}
		if hasPins && pinsAcceptMore(q.Pins, prevPins) {
			narrowed = true
		}
	} else if _, e := os.Lstat(path); !os.IsNotExist(e) {
		return nil, wire.Err("STATE_EXISTS")
	}

	ingest := func() bool {
		allRead := len(fetched) > 0
		for _, item := range fetched {
			c := item.coverage
			if !item.ok {
				allRead = false
			} else {
				m, e := wire.Extract(item.data)
				if e != nil {
					c.Status = "incomplete"
					partial = true
					allRead = false
				} else {
					for _, r := range m.Catalog {
						if err := j.Add(q.Pins, item.source, now(), r); err != nil {
							c.Issues = append(c.Issues, err.Error())
							if err.Error() != "STALE_SEQUENCE" {
								partial = true
							}
						}
					}
				}
			}
			out.Coverage = append(out.Coverage, c)
		}
		return allRead
	}
	if allSources {
		j.SourcesRead(ingest)
	} else {
		ingest()
	}

	// Write state before .pins on init or widening so a stop between them never
	// pairs updated pins with an older state missing the gap or newly read
	// records, and write .pins before state on narrowing so retired keys are on
	// disk before any gap is cleared. When one run both widens and narrows
	// while clearing the gap, remove .pins first so a stop before the final
	// .pins write leaves no .pins and the next run fails closed.
	if init {
		if e := save(path, j, true); e != nil {
			return nil, e
		}
		if e := savePins(path, q.Pins); e != nil {
			return nil, e
		}
	} else if widened && narrowed && !j.Statement().RefusedKey {
		if e := removePins(path); e != nil {
			return nil, e
		}
		if e := save(path, j, false); e != nil {
			return nil, e
		}
		if e := savePins(path, q.Pins); e != nil {
			return nil, e
		}
	} else if widened {
		if e := save(path, j, false); e != nil {
			return nil, e
		}
		if e := savePins(path, q.Pins); e != nil {
			return nil, e
		}
	} else {
		if e := savePins(path, q.Pins); e != nil {
			return nil, e
		}
		if e := save(path, j, false); e != nil {
			return nil, e
		}
	}
	unlocked = true
	if unlock() != nil {
		return nil, wire.Err("STATE_LOCK")
	}

	at := now()
	out.Cache = j.View(q.Pins, at)
	if len(out.Cache.Candidates) > candidateLimit {
		out.Cache.Candidates = out.Cache.Candidates[:candidateLimit]
		out.Truncated = true
	}
	if partial {
		return out, wire.Err("UNRESOLVED")
	}
	v, e := q.Search(j, at, discovery.Illustrative{})
	if e != nil {
		return out, e
	}
	if len(v.Alternatives) > candidateLimit {
		v.Alternatives = v.Alternatives[:candidateLimit]
		out.Truncated = true
	}
	if len(v.Expired) > candidateLimit {
		v.Expired = v.Expired[:candidateLimit]
		out.Truncated = true
	}
	if len(v.Sponsored) > candidateLimit {
		v.Sponsored = v.Sponsored[:candidateLimit]
		out.Truncated = true
	}
	out.Selection = v
	if len(v.Alternatives) == 0 && len(v.Sponsored) == 0 {
		return out, wire.Err("NO_MATCH")
	}
	return out, nil
}
