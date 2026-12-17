package main

import (
	"fmt"
	"time"

	"github.com/anishathalye/porcupine"
)

// selftest mutates a known-good synthetic history and asserts that each checker rejects the
// mutation. It runs no server: it exists to prove the checkers are not vacuously passing.
func selfTest() int {
	baseHistory := &History{
		KeyLabels: map[string]string{"k1": "a", "k2": "b"},
		Ops: []Op{
			{Client: 0, Key: "k1", Kind: KindCreate, Call: 1, RealReturn: 2, InVal: 10, Out: OutOk, OutRV: 1, OutVal: 10},
			{Client: 1, Key: "k1", Kind: KindGet, Call: 3, RealReturn: 4, Out: OutOk, OutVal: 10, OutRV: 1},
			{Client: 1, Key: "k1", Kind: KindUpdate, Call: 5, RealReturn: 6, InNew: 20, InRV: 1, HasRV: true, Out: OutOk, OutRV: 2, OutVal: 20},
			{Client: 2, Key: "k2", Kind: KindCreate, Call: 7, RealReturn: 8, InVal: 30, Out: OutOk, OutRV: 3, OutVal: 30},
			{Client: 2, Key: "k1", Kind: KindDelete, Call: 9, RealReturn: 10, InRV: 2, HasRV: true, Out: OutOk},
		},
	}
	baseFinal := map[string]serverState{
		"k2": {Exists: true, Value: 30, RV: 3},
	}
	baseObs := []*watcherObs{{
		Name: "selftest", LabelVal: "", StartRV: 0,
		Final: map[string]serverState{
			"k1": {Exists: false, RV: 4},
			"k2": {Exists: true, Value: 30, RV: 3},
		},
		Streams: []streamObs{{
			From: 0,
			Events: []watchEvent{
				{Type: "ADDED", Key: "k1", RV: 1, Val: 10, HasVal: true, At: 2},
				{Type: "MODIFIED", Key: "k1", RV: 2, Val: 20, HasVal: true, At: 6},
				{Type: "ADDED", Key: "k2", RV: 3, Val: 30, HasVal: true, At: 8},
				{Type: "DELETED", Key: "k1", RV: 4, At: 10},
				{Type: "BOOKMARK", RV: 4, At: 11},
			},
		}},
	}}

	run := func(h *History, obs []*watcherObs, final map[string]serverState) []string {
		var errs []string
		res, _ := porcupine.CheckOperationsVerbose(makeModel(), toOperations(h), 5*time.Second)
		if res != porcupine.Ok {
			errs = append(errs, fmt.Sprintf("linearizability=%s", res))
		}
		errs = append(errs, checkRVMono(h)...)
		errs = append(errs, checkWatches(h, obs, final, h.KeyLabels)...)
		return errs
	}

	if errs := run(baseHistory, baseObs, baseFinal); len(errs) != 0 {
		fmt.Printf("SELFTEST BASELINE FAILED (checker rejects a valid history):\n")
		for _, e := range errs {
			fmt.Printf("  - %s\n", e)
		}
		return 1
	}
	fmt.Println("SELFTEST baseline: PASS (valid history accepted)")

	// Baseline for the RBAC-restricted watcher: only k1 (grp=a) is in scope.
	restrictedObs := func() *watcherObs {
		return &watcherObs{
			Name: "restricted", LabelVal: "a", StartRV: 0, Restricted: true,
			Final: map[string]serverState{"k1": {Exists: false, RV: 4}},
			Streams: []streamObs{{
				From: 0,
				Events: []watchEvent{
					{Type: "ADDED", Key: "k1", RV: 1, Val: 10, HasVal: true, At: 2},
					{Type: "MODIFIED", Key: "k1", RV: 2, Val: 20, HasVal: true, At: 6},
					{Type: "DELETED", Key: "k1", RV: 4, At: 10},
					{Type: "BOOKMARK", RV: 4, At: 11},
				},
			}},
		}
	}
	if errs := run(baseHistory, []*watcherObs{restrictedObs()}, baseFinal); len(errs) != 0 {
		fmt.Printf("SELFTEST restricted-baseline FAILED (checker rejects a valid restricted history):\n")
		for _, e := range errs {
			fmt.Printf("  - %s\n", e)
		}
		return 1
	}
	fmt.Println("SELFTEST restricted-baseline: PASS (in-scope history accepted)")

	failed := 0
	expectFail := func(name string, h *History, obs []*watcherObs, final map[string]serverState) {
		errs := run(h, obs, final)
		if len(errs) == 0 {
			fmt.Printf("SELFTEST %-24s FAIL (checker did not reject the mutation)\n", name)
			failed++
			return
		}
		fmt.Printf("SELFTEST %-24s PASS (%s)\n", name, errs[0])
	}

	// 1. stale read: a GET returns a value that was never current at any point in its interval.
	h := copyHistory(baseHistory)
	for i := range h.Ops {
		if h.Ops[i].Kind == KindGet {
			h.Ops[i].OutVal = 99
		}
	}
	expectFail("stale-read", h, copyObs(baseObs), baseFinal)

	// 2. lost write: a successful write's watch event is dropped.
	obs := copyObs(baseObs)
	obs[0].Streams[0].Events = append(obs[0].Streams[0].Events[:2], obs[0].Streams[0].Events[3:]...)
	expectFail("lost-write", copyHistory(baseHistory), obs, baseFinal)

	// 3. reordered events: rv goes backwards within a stream.
	obs = copyObs(baseObs)
	ev := obs[0].Streams[0].Events
	ev[0], ev[1] = ev[1], ev[0]
	expectFail("reordered-event", copyHistory(baseHistory), obs, baseFinal)

	// 4. phantom write: an event with an rv no operation produced, and no indeterminate write.
	obs = copyObs(baseObs)
	obs[0].Streams[0].Events = append(obs[0].Streams[0].Events,
		watchEvent{Type: "MODIFIED", Key: "k2", RV: 99, Val: 99, HasVal: true, At: 12})
	expectFail("phantom-write", copyHistory(baseHistory), obs, baseFinal)

	// 5. rv order: B was invoked after A returned, but B got a smaller global rv.
	h = &History{
		KeyLabels: map[string]string{"k1": "a", "k2": "b"},
		Ops: []Op{
			{Client: 0, Key: "k1", Kind: KindCreate, Call: 1, RealReturn: 2, InVal: 1, Out: OutOk, OutRV: 10, OutVal: 1},
			{Client: 1, Key: "k2", Kind: KindCreate, Call: 3, RealReturn: 4, InVal: 2, Out: OutOk, OutRV: 9, OutVal: 2},
		},
	}
	expectFail("rv-not-global", h, nil, map[string]serverState{})

	// 6. watch from R delivers an event at rv <= R.
	obs = copyObs(baseObs)
	obs[0].Streams[0].From = 1
	expectFail("watch-from-too-new", copyHistory(baseHistory), obs, baseFinal)

	// 7. bookmark watermark runs ahead of an event (the event arrives after a bookmark that
	// claims to include it).
	obs = copyObs(baseObs)
	ev = obs[0].Streams[0].Events
	// move BOOKMARK (index 4) before DELETED (index 3)
	ev[3], ev[4] = ev[4], ev[3]
	expectFail("bookmark-ahead", copyHistory(baseHistory), obs, baseFinal)

	// 8. RBAC leak: a restricted watcher receives an object outside its label selector.
	ro := restrictedObs()
	ro.Streams[0].Events[0].OutOfScope = true
	expectFail("restricted-leak", copyHistory(baseHistory), []*watcherObs{ro}, baseFinal)

	// 9. restricted final state: the materialized state disagrees with the fresh LIST.
	ro = restrictedObs()
	ro.Final["k1"] = serverState{Exists: true, Value: 10, RV: 1}
	expectFail("restricted-final-state", copyHistory(baseHistory), []*watcherObs{ro}, baseFinal)

	// 10. global real-time order: swap the rvs of two non-overlapping writes on different keys.
	// A (k1) returned at 2, B (k2) was invoked at 7, so rv(A) < rv(B) is required; swapping makes
	// rv(A)=3 > rv(B)=1. Run only the RT checker so this proves that checker, not porcupine.
	h = copyHistory(baseHistory)
	h.Ops[0].OutRV, h.Ops[3].OutRV = h.Ops[3].OutRV, h.Ops[0].OutRV
	if errs, pairs := checkRTOrder(h); len(errs) == 0 || pairs == 0 {
		fmt.Printf("SELFTEST %-24s FAIL (checker did not reject swapped rvs; pairs=%d)\n", "rt-rv-swap", pairs)
		failed++
	} else {
		fmt.Printf("SELFTEST %-24s PASS (%d pairs, %s)\n", "rt-rv-swap", pairs, errs[0])
	}

	// Finalizer baseline: a held delete sets deletionTimestamp at a new rv (MODIFIED), the object
	// stays readable, and dropping the finalizer deletes it at that update's rv (DELETED).
	finHistory := &History{
		KeyLabels: map[string]string{"k3": "a"},
		Fin:       map[string]bool{"k3": true},
		Ops: []Op{
			{Client: 0, Key: "k3", Kind: KindCreate, Call: 1, RealReturn: 2, InVal: 40, InFin: true, Out: OutOk, OutRV: 5, OutVal: 40, OutFin: true},
			{Client: 1, Key: "k3", Kind: KindDelete, Call: 3, RealReturn: 4, InRV: 5, HasRV: true, Out: OutOk, OutRV: 6, OutVal: 40, OutFin: true, OutDel: true},
			{Client: 2, Key: "k3", Kind: KindGet, Call: 5, RealReturn: 6, Out: OutOk, OutRV: 6, OutVal: 40, OutFin: true, OutDel: true},
			{Client: 1, Key: "k3", Kind: KindUpdate, Call: 7, RealReturn: 8, InNew: 50, InRV: 6, HasRV: true, Out: OutOk, OutRV: 7, OutVal: 50, OutDel: true},
			{Client: 2, Key: "k3", Kind: KindGet, Call: 9, RealReturn: 10, Out: OutFail, Code: 404},
		},
	}
	finObs := []*watcherObs{{
		Name: "selftest-fin", LabelVal: "a",
		Final: map[string]serverState{"k3": {Exists: false, RV: 7}},
		Streams: []streamObs{{From: 4, Events: []watchEvent{
			{Type: "ADDED", Key: "k3", RV: 5, Val: 40, HasVal: true, At: 2},
			{Type: "MODIFIED", Key: "k3", RV: 6, Val: 40, HasVal: true, At: 4},
			{Type: "DELETED", Key: "k3", RV: 7, At: 8},
			{Type: "BOOKMARK", RV: 7, At: 11},
		}}},
	}}
	finFinal := map[string]serverState{}
	if errs := run(finHistory, finObs, finFinal); len(errs) != 0 {
		fmt.Printf("SELFTEST finalizer-baseline FAILED (checker rejects a valid finalizer history):\n")
		for _, e := range errs {
			fmt.Printf("  - %s\n", e)
		}
		return 1
	}
	fmt.Println("SELFTEST finalizer-baseline: PASS (held delete + finalizer removal accepted)")

	// 11. the delete ignores the finalizer and removes the object at once.
	h = copyHistory(finHistory)
	h.Ops[1].OutRV, h.Ops[1].OutVal, h.Ops[1].OutFin, h.Ops[1].OutDel = 0, 0, false, false
	expectFail("finalizer-ignored", h, copyObs(finObs), finFinal)

	// 12. an object held by its finalizer is lost: the read after the held delete is a 404.
	h = copyHistory(finHistory)
	h.Ops[2] = Op{Client: 2, Key: "k3", Kind: KindGet, Call: 5, RealReturn: 6, Out: OutFail, Code: 404}
	expectFail("finalizer-lost", h, copyObs(finObs), finFinal)

	// 13. resurrection: the object is readable after its finalizer was dropped.
	h = copyHistory(finHistory)
	h.Ops[4] = Op{Client: 2, Key: "k3", Kind: KindGet, Call: 9, RealReturn: 10, Out: OutOk, OutRV: 6, OutVal: 40, OutFin: true, OutDel: true}
	expectFail("finalizer-resurrect", h, copyObs(finObs), finFinal)

	// 14. the DELETED event of the finalizer removal is missing from the watch.
	obs = copyObs(finObs)
	ev = obs[0].Streams[0].Events
	obs[0].Streams[0].Events = append(ev[:2], ev[3:]...)
	expectFail("finalizer-delete-unseen", copyHistory(finHistory), obs, finFinal)

	if failed != 0 {
		fmt.Printf("SELFTEST FAILED: %d mutation(s) not detected\n", failed)
		return 1
	}
	fmt.Println("SELFTEST PASS: all checkers reject their mutations")
	return 0
}

func copyHistory(h *History) *History {
	cp := &History{KeyLabels: map[string]string{}, Fin: h.Fin, Ops: append([]Op(nil), h.Ops...)}
	for k, v := range h.KeyLabels {
		cp.KeyLabels[k] = v
	}
	return cp
}

func copyObs(in []*watcherObs) []*watcherObs {
	out := make([]*watcherObs, len(in))
	for i, w := range in {
		cp := &watcherObs{Name: w.Name, LabelVal: w.LabelVal, StartRV: w.StartRV, Restricted: w.Restricted, Final: map[string]serverState{}}
		for k, v := range w.Final {
			cp.Final[k] = v
		}
		for _, s := range w.Streams {
			cs := streamObs{From: s.From, Resynced: s.Resynced, Err: s.Err}
			cs.Events = append(cs.Events, s.Events...)
			cp.Streams = append(cp.Streams, cs)
		}
		out[i] = cp
	}
	return out
}
