package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"sync"
	"time"
)

type serverState struct {
	Exists bool
	Value  int64
	RV     uint64
}

type watchEvent struct {
	Type string // ADDED | MODIFIED | DELETED | BOOKMARK
	Key  string
	RV   uint64
	Val  int64
	// HasVal is false for DELETED (the stub only carries metadata) and BOOKMARK.
	HasVal bool
	// OutOfScope is set when an RBAC-restricted watcher received an object whose labels do
	// not satisfy its label selector (a leak). DELETED stubs are exempt: the selector-leaving
	// stub is part of the contract.
	OutOfScope bool
	At         int64
}

type streamObs struct {
	From     uint64
	Events   []watchEvent
	Resynced bool
	Err      string
}

type watcherObs struct {
	Name       string
	LabelVal   string
	StartRV    uint64
	Restricted bool
	Streams    []streamObs
	Final      map[string]serverState
}

// watcher is one live watch client. It reconnects from the last seen rv on error and relists on
// 410 Gone, exactly as a well-behaved controller does.
type watcher struct {
	c          *client
	name       string
	labelVal   string
	startRV    uint64
	ns         string
	restricted bool

	mu      sync.Mutex
	from    uint64
	streams []*streamObs
	final   map[string]serverState
	maxBook int64 // max bookmark rv seen (for end-of-run catch-up)
}

func newWatcher(c *client, name, ns, labelVal string, fromZero bool, seed map[string]serverState, startRV uint64, restricted bool) *watcher {
	w := &watcher{
		c:          c,
		name:       name,
		labelVal:   labelVal,
		startRV:    startRV,
		ns:         ns,
		restricted: restricted,
		final:      map[string]serverState{},
	}
	if fromZero {
		w.startRV = 0
		w.from = 0
	} else {
		w.from = startRV
		for k, v := range seed {
			w.final[k] = v
		}
	}
	return w
}

func (w *watcher) run(ctx context.Context) {
	for ctx.Err() == nil {
		st := &streamObs{From: w.from}
		w.mu.Lock()
		w.streams = append(w.streams, st)
		w.mu.Unlock()
		w.watchOnce(ctx, st)
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (w *watcher) scopeURL(from uint64) string {
	q := url.Values{}
	q.Set("watch", "true")
	q.Set("allowWatchBookmarks", "true")
	q.Set("resourceVersion", fmt.Sprintf("%d", from))
	if w.labelVal != "" {
		q.Set("labelSelector", "grp="+w.labelVal)
	}
	return fmt.Sprintf("%s/apis/demo.tenon.io/v1/namespaces/%s/widgets?%s", w.c.base, w.ns, q.Encode())
}

type wireEvent struct {
	Type   string          `json:"type"`
	Object json.RawMessage `json:"object"`
}

// watchOnce consumes one HTTP watch connection. It updates w.from and, on 410, relists from 0.
func (w *watcher) watchOnce(ctx context.Context, st *streamObs) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, w.scopeURL(w.from), nil)
	if err != nil {
		st.Err = err.Error()
		return
	}
	resp, err := w.c.streamHC.Do(req)
	if err != nil {
		if ctx.Err() == nil {
			st.Err = err.Error()
		}
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if resp.StatusCode == http.StatusGone {
			st.Resynced = true
			w.relist(ctx, st)
			return
		}
		st.Err = fmt.Sprintf("watch HTTP %d: %s", resp.StatusCode, trimBody(body))
		return
	}
	dec := json.NewDecoder(bufio.NewReader(resp.Body))
	for {
		var ev wireEvent
		if err := dec.Decode(&ev); err != nil {
			if ctx.Err() == nil && err != io.EOF {
				st.Err = err.Error()
			}
			return
		}
		var obj object
		if len(ev.Object) > 0 {
			if err := json.Unmarshal(ev.Object, &obj); err != nil {
				st.Err = "decode object: " + err.Error()
				return
			}
		}
		at := nowNanos()
		if ev.Type == "ERROR" {
			var status struct {
				Code int `json:"code"`
			}
			_ = json.Unmarshal(ev.Object, &status)
			if status.Code == 410 {
				st.Resynced = true
				w.relist(ctx, st)
				return
			}
			st.Err = fmt.Sprintf("watch ERROR %d", status.Code)
			return
		}
		rv, err := parseRV(obj.Metadata.ResourceVersion)
		if err != nil {
			st.Err = "bad resourceVersion: " + err.Error()
			return
		}
		we := watchEvent{Type: ev.Type, RV: rv, At: at}
		if ev.Type != "BOOKMARK" {
			we.Key = obj.Metadata.Name
			if ev.Type != "DELETED" {
				we.Val = obj.Spec.N
				we.HasVal = true
				// RBAC label selectors must keep objects outside the rule out of the stream.
				we.OutOfScope = w.restricted && obj.Metadata.Labels["grp"] != w.labelVal
			}
		}
		w.mu.Lock()
		st.Events = append(st.Events, we)
		if ev.Type == "BOOKMARK" {
			if int64(rv) > w.maxBook {
				w.maxBook = int64(rv)
			}
			if rv > w.from {
				w.from = rv
			}
		} else {
			if rv > w.from {
				w.from = rv
			}
			switch ev.Type {
			case "ADDED", "MODIFIED":
				w.final[we.Key] = serverState{Exists: true, Value: we.Val, RV: rv}
			case "DELETED":
				w.final[we.Key] = serverState{Exists: false, RV: rv}
			}
		}
		w.mu.Unlock()
	}
}

// relist is the 410 recovery path: read current state, then watch from the list rv.
func (w *watcher) relist(ctx context.Context, st *streamObs) {
	items, rv, err := w.c.listObjects(ctx, w.ns, w.labelVal)
	if err != nil {
		st.Err = "relist: " + err.Error()
		return
	}
	final := map[string]serverState{}
	for k, v := range items {
		final[k] = serverState{Exists: true, Value: v.Value, RV: v.RV}
	}
	w.mu.Lock()
	w.final = final
	w.from = rv
	w.mu.Unlock()
}

func (w *watcher) snapshot() *watcherObs {
	w.mu.Lock()
	defer w.mu.Unlock()
	obs := &watcherObs{Name: w.name, LabelVal: w.labelVal, StartRV: w.startRV, Restricted: w.restricted, Final: map[string]serverState{}}
	for k, v := range w.final {
		obs.Final[k] = v
	}
	for _, s := range w.streams {
		cp := streamObs{From: s.From, Resynced: s.Resynced, Err: s.Err}
		cp.Events = append(cp.Events, s.Events...)
		obs.Streams = append(obs.Streams, cp)
	}
	return obs
}

func (w *watcher) bookmark() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return uint64(w.maxBook)
}

// ---------------------------------------------------------------- watch checker

func inScope(labelVal, key string, keyLabels map[string]string) bool {
	return labelVal == "" || keyLabels[key] == labelVal
}

// checkWatches validates every watch invariant Tenon claims:
// - events in one stream have strictly increasing rv and never go back below a bookmark watermark
// - a watch from R never delivers a non-bookmark event with rv <= R
// - every ADDED/MODIFIED/DELETED event corresponds to a write the history says happened
// (acked or indeterminate), so there are no phantom writes
// - after a bookmark W, every acked write with rv <= W for an in-scope key was delivered
// (unless the stream had to resync, where skips are allowed)
// - a label-restricted watcher never receives an object outside its rule's selector
// - the final materialized state equals a fresh LIST after the cluster healed
func checkWatches(h *History, obs []*watcherObs, final map[string]serverState, keyLabels map[string]string) []string {
	var errs []string
	acks := buildAcks(h.Ops)
	for _, w := range obs {
		for si, st := range w.Streams {
			var lastEvent uint64
			var lastFrame uint64
			if st.From > 0 {
				lastEvent = st.From - 1
				lastFrame = st.From - 1
			}
			haveEvent := false
			var lastBookmark uint64
			seen := map[string]uint64{}
			for _, ev := range st.Events {
				if ev.Type == "BOOKMARK" {
					if ev.RV < lastFrame {
						errs = append(errs, fmt.Sprintf("%s stream %d: bookmark rv %d < previous frame rv %d", w.Name, si, ev.RV, lastFrame))
					}
					if ev.RV > lastBookmark {
						lastBookmark = ev.RV
					}
					if ev.RV > lastFrame {
						lastFrame = ev.RV
					}
					if !st.Resynced {
						for _, a := range acks.Writes {
							if a.RV <= st.From || a.RV > ev.RV || !inScope(w.LabelVal, a.Key, keyLabels) {
								continue
							}
							// A watch from 0 starts with the current state: a key deleted since
							// (acked deletes carry no rv) has no event at all.
							if seen[a.Key] < a.RV && !(st.From == 0 && deletedBetween(acks.DeleteSpans[a.Key], a.Call, ev.At)) {
								errs = append(errs, fmt.Sprintf("%s stream %d: bookmark %d at %d but acked write %s rv=%d was not delivered (last event rv=%d)",
									w.Name, si, ev.RV, ev.At, a.Key, a.RV, seen[a.Key]))
							}
						}
					}
					continue
				}
				// Tenon stubs DELETED/BOOKMARK objects, so only non-stub events have values.
				if haveEvent && ev.RV <= lastEvent {
					errs = append(errs, fmt.Sprintf("%s stream %d: event %s %s rv=%d not strictly greater than previous event rv=%d",
						w.Name, si, ev.Type, ev.Key, ev.RV, lastEvent))
				}
				if lastBookmark > 0 && ev.RV <= lastBookmark {
					errs = append(errs, fmt.Sprintf("%s stream %d: event %s %s rv=%d <= bookmark watermark %d",
						w.Name, si, ev.Type, ev.Key, ev.RV, lastBookmark))
				}
				if ev.RV <= st.From {
					errs = append(errs, fmt.Sprintf("%s stream %d: watch from rv=%d delivered %s rv=%d", w.Name, si, st.From, ev.Type, ev.RV))
				}
				if ev.RV > seen[ev.Key] {
					seen[ev.Key] = ev.RV
				}
				if ev.RV > lastFrame {
					lastFrame = ev.RV
				}
				lastEvent = ev.RV
				haveEvent = true

				// Phantom check.
				if ev.Type == "DELETED" {
					if a, ok := acks.ByRV[ev.RV]; ok {
						errs = append(errs, fmt.Sprintf("%s: DELETED %s rv=%d is the rv of acked %s", w.Name, ev.Key, ev.RV, a.Kind))
					} else if !hasBefore(acks.DeleteAcks[ev.Key], ev.At) && !hasBefore(acks.Indet[ev.Key], ev.At) {
						errs = append(errs, fmt.Sprintf("%s: DELETED %s rv=%d has no acked delete or indeterminate write", w.Name, ev.Key, ev.RV))
					}
				} else if ev.HasVal {
					if a, ok := acks.ByRV[ev.RV]; ok {
						if a.Key != ev.Key || a.Val != ev.Val {
							errs = append(errs, fmt.Sprintf("%s: %s %s rv=%d val=%d does not match acked %s %s rv=%d val=%d",
								w.Name, ev.Type, ev.Key, ev.RV, ev.Val, a.Kind, a.Key, a.RV, a.Val))
						}
					} else if !hasBefore(acks.Indet[ev.Key], ev.At) {
						errs = append(errs, fmt.Sprintf("%s: phantom %s %s rv=%d val=%d (no acked write with that rv and no indeterminate write)",
							w.Name, ev.Type, ev.Key, ev.RV, ev.Val))
					}
				}
				// A label-restricted watcher must never see an object outside its selector.
				if ev.OutOfScope {
					errs = append(errs, fmt.Sprintf("%s: leak: restricted watch (grp=%s) received %s %s rv=%d",
						w.Name, w.LabelVal, ev.Type, ev.Key, ev.RV))
				}
			}
		}

		// Final state must equal a fresh LIST for every key in this watcher's scope.
		for k, want := range final {
			if !inScope(w.LabelVal, k, keyLabels) {
				continue
			}
			got := w.Final[k]
			if got != want {
				errs = append(errs, fmt.Sprintf("%s: final state of %s = %+v, LIST says %+v", w.Name, k, got, want))
			}
		}
		for k, got := range w.Final {
			if !inScope(w.LabelVal, k, keyLabels) {
				continue
			}
			if _, ok := final[k]; !ok && got.Exists {
				errs = append(errs, fmt.Sprintf("%s: final state says %s exists (%+v) but LIST does not", w.Name, k, got))
			}
		}
	}
	return errs
}

// checkRVMono enforces Tenon's global revision contract for observed successful writes:
// rv is unique per write, and if A returned ok before B was invoked then rv(A) < rv(B), even for
// different keys (the revision is global).
func checkRVMono(h *History) []string {
	errs, _ := checkRTOrder(h)
	return errs
}

// checkRTOrder is the cross-group real-time order checker. Acknowledged writes from all keys are
// sorted by return time; visiting them in invocation order keeps a running maximum rv of every
// write whose response arrived before the current invocation, which must be < the current rv.
// O(n log n), O(n). The second result is the number of (A,B) real-time constraints enforced (sum
// over B of the writes A with A.At < B.Call), reported so a pass is visibly non-vacuous.
func checkRTOrder(h *History) ([]string, int64) {
	var errs []string
	acks := buildAcks(h.Ops)
	seen := map[uint64]string{}
	for _, a := range acks.Writes {
		if prev, ok := seen[a.RV]; ok {
			errs = append(errs, fmt.Sprintf("resourceVersion %d used by two writes: %s and %s", a.RV, prev, a.Key))
		}
		seen[a.RV] = a.Key
	}
	// Writes are sorted by return time. For each write B, every write A that returned before
	// B.Call must have a smaller rv.
	sorted := acks.Writes // sorted by return time (buildAcks)
	// Visit B in invocation order so the prefix of writes returned before B.Call only grows.
	byCall := append([]ack(nil), acks.Writes...)
	sort.Slice(byCall, func(i, j int) bool { return byCall[i].Call < byCall[j].Call })
	var i int
	var pairs int64
	var maxAck ack
	haveMax := false
	for _, b := range byCall {
		for i < len(sorted) && sorted[i].At < b.Call {
			if !haveMax || sorted[i].RV > maxAck.RV {
				maxAck = sorted[i]
				haveMax = true
			}
			i++
		}
		pairs += int64(i)
		if haveMax && maxAck.RV >= b.RV {
			errs = append(errs, fmt.Sprintf("rv order violation: %s rv=%d returned at %d before %s rv=%d invoked at %d",
				maxAck.Key, maxAck.RV, maxAck.At, b.Key, b.RV, b.Call))
		}
	}
	return errs, pairs
}

func trimBody(b []byte) string {
	const max = 300
	if len(b) > max {
		return string(b[:max]) + "..."
	}
	return string(b)
}
