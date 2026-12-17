package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/anishathalye/porcupine"
)

var t0 = time.Now()

func nowNanos() int64 { return time.Since(t0).Nanoseconds() }

func main() {
	var (
		server          = flag.String("server", "", "base URL, e.g. https://127.0.0.1:6443")
		ca              = flag.String("ca", "", "CA bundle")
		cert            = flag.String("cert", "", "client certificate")
		key             = flag.String("key", "", "client key")
		rcert           = flag.String("restricted-cert", "", "RBAC-restricted client certificate (enables the restricted watchers)")
		rkey            = flag.String("restricted-key", "", "RBAC-restricted client key")
		ns              = flag.String("ns", "jepsen", "TenonNamespace to use")
		keys            = flag.Int("keys", 16, "number of keys (objects)")
		clients         = flag.Int("clients", 8, "concurrent clients")
		duration        = flag.Duration("duration", 60*time.Second, "workload duration")
		seed            = flag.Int64("seed", 1, "RNG seed")
		stopFile        = flag.String("stop-file", "", "created when the workload phase ends (stops the nemesis loop)")
		artifacts       = flag.String("artifacts", "", "directory for history.json / porcupine.html on failure")
		selftest        = flag.Bool("selftest", false, "run checker mutation self-test and exit")
		nondetTimeout   = flag.Duration("check-timeout", 90*time.Second, "porcupine timeout")
		checkParallel   = flag.Int("check-parallel", 2, "key partitions checked concurrently (memory bound)")
		catchupTimeout  = flag.Duration("catchup-timeout", 60*time.Second, "how long to wait for watch bookmarks after healing")
		readyFile       = flag.String("ready-file", "", "touched after setup so the external nemesis can start faults")
		verboseProgress = flag.Bool("v", false, "print progress")
	)
	flag.Parse()
	if *selftest {
		os.Exit(selfTest())
	}
	if *server == "" || *ca == "" || *cert == "" || *key == "" {
		fmt.Fprintln(os.Stderr, "required: -server -ca -cert -key")
		os.Exit(2)
	}
	code := run(*server, *ns, *ca, *cert, *key, *rcert, *rkey, *keys, *clients, *duration, *seed,
		*stopFile, *artifacts, *readyFile, *nondetTimeout, *catchupTimeout, *checkParallel, *verboseProgress)
	os.Exit(code)
}

func run(server, ns, ca, cert, key, rcert, rkey string, nkeys, nclients int, duration time.Duration,
	seed int64, stopFile, artifactDir, readyFile string, checkTimeout, catchupTimeout time.Duration,
	checkParallelKeys int, verbose bool) int {
	c, err := newClient(server, ns, ca, cert, key)
	if err != nil {
		fmt.Fprintf(os.Stderr, "client: %v\n", err)
		return 2
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := c.setup(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "setup: %v\n", err)
		return 2
	}
	// Optional second identity: ./smoke.sh jepsen binds jepsen-restricted to a get/list/watch
	// role whose labelSelector is grp=a. Its watchers are the RBAC-restricted coverage.
	var rc *client
	var rbacErrs []string
	if rcert != "" && rkey != "" {
		rc, err = newClient(server, ns, ca, rcert, rkey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "restricted client: %v\n", err)
			return 2
		}
		// Wait for the node's RBAC snapshot (the role/binding are applied by the script).
		deadline := time.Now().Add(60 * time.Second)
		for {
			if _, _, err = rc.listObjects(ctx, ns, "a"); err == nil {
				break
			}
			if time.Now().After(deadline) {
				fmt.Fprintf(os.Stderr, "restricted identity cannot list grp=a: %v\n", err)
				return 2
			}
			select {
			case <-ctx.Done():
				return 2
			case <-time.After(100 * time.Millisecond):
			}
		}
		if err := restrictedListForbidden(ctx, rc, ns); err != nil {
			rbacErrs = append(rbacErrs, err.Error())
		}
	}
	keyLabels := map[string]string{}
	fin := map[string]bool{}
	keys := make([]string, nkeys)
	for i := range keys {
		keys[i] = fmt.Sprintf("jkey-%02d", i)
		if i%2 == 0 {
			keyLabels[keys[i]] = "a"
		} else {
			keyLabels[keys[i]] = "b"
		}
		fin[keys[i]] = i%3 == 2
	}

	h := &History{KeyLabels: keyLabels, Fin: fin}
	var mu sync.Mutex
	r := &runner{c: c, h: h, mu: &mu, keys: keys, ns: ns, stopFile: stopFile, seed: seed}

	// Warm-up: one object per key, recorded in the history (model starts from "absent"). Watchers
	// start afterwards, so a watcher from a recent rv also gets a realistic starting point.
	for i, k := range keys {
		call := nowNanos()
		val := int64(1000 + i)
		b, _ := json.Marshal(widgetBody(ns, k, keyLabels[k], val, fin[k]))
		code, body, err := c.request(ctx, "POST", fmt.Sprintf("/apis/demo.tenon.io/v1/namespaces/%s/widgets", ns), "application/json", b)
		ret := nowNanos()
		op := Op{Client: 0, Key: k, Kind: KindCreate, Call: call, RealReturn: ret, InVal: val, InFin: fin[k]}
		r.finishWrite(&op, code, body, err, val)
		if op.Out != OutOk {
			fmt.Fprintf(os.Stderr, "warmup create %s: %s\n", k, op.String())
		}
	}

	_, listRV, err := c.listObjects(ctx, ns, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "warmup list: %v\n", err)
		return 2
	}
	seedState := func(cl *client, sel string) map[string]serverState {
		out := map[string]serverState{}
		var (
			items map[string]struct {
				Value int64
				RV    uint64
			}
			err error
		)
		if sel == "" {
			items, _, err = cl.listObjects(ctx, ns, "")
		} else {
			items, _, err = cl.listObjects(ctx, ns, sel)
		}
		if err == nil {
			for k, v := range items {
				out[k] = serverState{Exists: true, Value: v.Value, RV: v.RV}
			}
		}
		return out
	}

	watchers := []*watcher{
		newWatcher(c.withBase(c.bases[0]), "all-from-0", ns, "", true, nil, 0, false),
		newWatcher(c.withBase(c.bases[1%len(c.bases)]), "all-from-recent", ns, "", false, seedState(c, ""), listRV, false),
		newWatcher(c.withBase(c.bases[2%len(c.bases)]), "grp-a-from-0", ns, "a", true, nil, 0, false),
		newWatcher(c.withBase(c.bases[0]), "grp-a-from-recent", ns, "a", false, seedState(c, "a"), listRV, false),
	}
	if rc != nil {
		// same selector watchers, but only the label-scoped RBAC identity may open them.
		watchers = append(watchers,
			newWatcher(rc, "grp-a-from-0-restricted", ns, "a", true, nil, 0, true),
			newWatcher(rc, "grp-a-resume-restricted", ns, "a", false, seedState(rc, "a"), listRV, true),
		)
	}
	if verbose {
		fmt.Printf("servers=%v watching from rv=%d with %d watchers\n", c.bases, listRV, len(watchers))
	}
	for _, w := range watchers {
		go w.run(ctx)
	}
	if readyFile != "" {
		_ = os.WriteFile(readyFile, []byte("ready\n"), 0o644)
	}

	until := time.Now().Add(duration)
	var wg sync.WaitGroup
	for i := 1; i <= nclients; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			rc := *r
			rc.c = c.withBase(c.bases[(id-1)%len(c.bases)])
			n := rc.runClient(ctx, id, until)
			if verbose {
				fmt.Printf("client %d (%s): %d ops\n", id, rc.c.base, n)
			}
		}(i)
	}
	wg.Wait()

	// Outcome mix, so a PASS still reports how much of the workload was indeterminate and which
	// HTTP error codes the API returned (5xx/504 are the interesting ones under faults).
	var nok, nfail, ninfo, held, released, readDel int
	codes := map[int]int{}
	for _, o := range h.Ops {
		switch o.Out {
		case OutOk:
			nok++
		case OutFail:
			nfail++
		default:
			ninfo++
			codes[o.Code]++
		}
		switch {
		case o.Out != OutOk:
		case o.Kind == KindDelete && o.OutRV != 0:
			held++
		case o.Kind == KindUpdate && o.OutDel && !o.OutFin:
			released++
		case o.Kind == KindGet && o.OutDel:
			readDel++
		}
	}
	fmt.Printf("outcomes: %d ok, %d fail, %d info; info codes: %v\n", nok, nfail, ninfo, codes)
	fmt.Printf("finalizers: %d deletes held, %d completed by finalizer removal, %d reads of deleting objects\n",
		held, released, readDel)

	// Tell the external nemesis loop to stop, then wait for a healthy, serving node.
	if stopFile != "" {
		_ = os.WriteFile(stopFile, []byte("done\n"), 0o644)
	}
	healCtx, healCancel := context.WithTimeout(ctx, 150*time.Second)
	defer healCancel()
	if err := waitServing(healCtx, c); err != nil {
		fmt.Fprintf(os.Stderr, "cluster did not heal: %v\n", err)
		// Continue to the checks: the recorded history is still meaningful and the report should
		// say whether this was a liveness or a safety failure.
	}

	// Fresh LIST is the ground truth for the watches.
	finalAll, finalRV, err := c.listObjects(ctx, ns, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "final list: %v\n", err)
		finalAll, finalRV = map[string]struct {
			Value int64
			RV    uint64
		}{}, 0
	}
	final := map[string]serverState{}
	for k, v := range finalAll {
		final[k] = serverState{Exists: true, Value: v.Value, RV: v.RV}
	}
	// A label-scoped role must still forbid an unselected whole-collection LIST after healing.
	if rc != nil {
		if err := restrictedListForbidden(ctx, rc, ns); err != nil {
			rbacErrs = append(rbacErrs, "after heal: "+err.Error())
		}
	}
	target := finalRV
	if acks := buildAcks(h.Ops); acks.MaxRV > target {
		target = acks.MaxRV
	}
	// Every watcher must receive a bookmark at least as new as the final write. This is the
	// quiescence point: after it, the materialized state must equal LIST.
	catchCtx, catchCancel := context.WithTimeout(ctx, catchupTimeout)
	defer catchCancel()
	for {
		behind := 0
		for _, w := range watchers {
			if w.bookmark() < target {
				behind++
			}
		}
		if behind == 0 {
			break
		}
		if catchCtx.Err() != nil {
			fmt.Fprintf(os.Stderr, "warning: %d watcher(s) did not reach bookmark rv %d\n", behind, target)
			break
		}
		select {
		case <-catchCtx.Done():
		case <-time.After(100 * time.Millisecond):
		}
	}
	time.Sleep(time.Second) // let any events queued behind the bookmark drain
	obs := make([]*watcherObs, len(watchers))
	for i, w := range watchers {
		obs[i] = w.snapshot()
	}
	cancel()

	// Per-op latency (unix ms of the call, latency ms, kind, outcome) for nemesis timelines.
	if artifactDir != "" {
		var lb strings.Builder
		for _, o := range h.Ops {
			fmt.Fprintf(&lb, "%d\t%.3f\t%d\t%d\n", t0.Add(time.Duration(o.Call)).UnixMilli(),
				float64(o.RealReturn-o.Call)/1e6, o.Kind, o.Out)
		}
		_ = os.WriteFile(filepath.Join(artifactDir, "latency.tsv"), []byte(lb.String()), 0o644)
	}

	// ---- checks
	var failures []string
	model := makeModel()
	ops := toOperations(h)
	res, info := checkKeys(model, ops, checkTimeout, checkParallelKeys)
	switch res {
	case porcupine.Ok:
		fmt.Printf("PASS linearizability: %d operations, %d keys (%d clients)\n", len(h.Ops), nkeys, nclients)
	case porcupine.Illegal:
		failures = append(failures, "linearizability: history is NOT linearizable")
	case porcupine.Unknown:
		failures = append(failures, fmt.Sprintf("linearizability: checker timed out after %s", checkTimeout))
	}
	if rvErrs, pairs := checkRTOrder(h); len(rvErrs) > 0 {
		failures = append(failures, rvErrs...)
	} else {
		fmt.Printf("PASS resourceVersion monotonicity: %d observed write revisions, %d cross-group real-time order pairs\n",
			len(buildAcks(h.Ops).Writes), pairs)
	}
	if watchErrs := checkWatches(h, obs, final, keyLabels); len(watchErrs) > 0 {
		failures = append(failures, watchErrs...)
	} else {
		fmt.Printf("PASS watch: %d watchers (%d RBAC-restricted), %d stream(s), final state matches LIST rv=%d\n",
			len(watchers), countRestricted(obs), countStreams(obs), finalRV)
	}
	if rc != nil {
		if len(rbacErrs) > 0 {
			failures = append(failures, rbacErrs...)
		} else {
			fmt.Println("PASS rbac: restricted identity watches/lists grp=a only (bare LIST 403)")
		}
	}

	if len(failures) > 0 {
		fmt.Printf("FAIL: %d checker error(s)\n", len(failures))
		limit := len(failures)
		if limit > 40 {
			limit = 40
		}
		for _, e := range failures[:limit] {
			fmt.Printf("  - %s\n", e)
		}
		if len(failures) > limit {
			fmt.Printf("  ... %d more\n", len(failures)-limit)
		}
		dumpArtifacts(artifactDir, h, obs, final, model, info, failures)
		return 1
	}
	fmt.Println("PASS all checks")
	return 0
}

// checkKeys runs the linearizability check one key partition at a time, at most
// parallel keys at once. Porcupine's own checkParallel starts every partition at once and its
// cache keeps one history-length bitset per entry (O(ops_per_key^2) memory); 16 keys x ~80k ops
// after a 30 min run needs >16 GB and is OOM-killed. Bounding the concurrency caps the working
// set at a few GB and does not weaken the check: keys are independent partitions.
func checkKeys(model porcupine.Model, ops []porcupine.Operation, timeout time.Duration, parallel int) (porcupine.CheckResult, porcupine.LinearizationInfo) {
	model.Partition = nil
	byKey := map[string][]porcupine.Operation{}
	var order []string
	for _, op := range ops {
		k := op.Input.(modelIn).Key
		if _, ok := byKey[k]; !ok {
			order = append(order, k)
		}
		byKey[k] = append(byKey[k], op)
	}
	type result struct {
		res  porcupine.CheckResult
		info porcupine.LinearizationInfo
	}
	results := make(chan result, len(order))
	sem := make(chan struct{}, parallel)
	for _, k := range order {
		go func(sub []porcupine.Operation) {
			sem <- struct{}{}
			defer func() { <-sem }()
			r, i := porcupine.CheckOperationsVerbose(model, sub, timeout)
			results <- result{r, i}
		}(byKey[k])
	}
	worst := porcupine.Ok
	var info porcupine.LinearizationInfo
	for range order {
		r := <-results
		if r.res == porcupine.Illegal || (r.res == porcupine.Unknown && worst == porcupine.Ok) {
			worst, info = r.res, r.info
		}
	}
	return worst, info
}

func countStreams(obs []*watcherObs) int {
	n := 0
	for _, w := range obs {
		n += len(w.Streams)
	}
	return n
}

func countRestricted(obs []*watcherObs) int {
	n := 0
	for _, w := range obs {
		if w.Restricted {
			n++
		}
	}
	return n
}

// restrictedListForbidden asserts that the label-scoped identity cannot LIST the whole
// collection without a selector. The role's labelSelector only authorizes requests whose
// selector implies grp=a, so the unselected request must be rejected.
func restrictedListForbidden(ctx context.Context, c *client, ns string) error {
	path := fmt.Sprintf("/apis/demo.tenon.io/v1/namespaces/%s/widgets", ns)
	code, body, err := c.request(ctx, http.MethodGet, path, "", nil)
	if err != nil {
		return fmt.Errorf("restricted list without labelSelector: %w", err)
	}
	if code != http.StatusForbidden {
		return fmt.Errorf("restricted list without labelSelector returned HTTP %d, want 403: %s", code, trimBody(body))
	}
	return nil
}

func waitServing(ctx context.Context, c *client) error {
	ok := 0
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if c.health(ctx) {
			ok++
			if ok >= 3 {
				if _, _, err := c.listObjects(ctx, c.ns, ""); err == nil {
					return nil
				}
			}
		} else {
			ok = 0
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func dumpArtifacts(dir string, h *History, obs []*watcherObs, final map[string]serverState,
	model porcupine.Model, info porcupine.LinearizationInfo, failures []string) {
	if dir == "" {
		dir = "."
	}
	_ = os.MkdirAll(dir, 0o755)
	payload := map[string]any{
		"failures":  failures,
		"ops":       h.Ops,
		"keyLabels": h.KeyLabels,
		"fin":       h.Fin,
		"watches":   obs,
		"final":     final,
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	hp := filepath.Join(dir, "history.json")
	if err := os.WriteFile(hp, b, 0o644); err == nil {
		fmt.Printf("history written to %s\n", hp)
	}
	vp := filepath.Join(dir, "porcupine.html")
	if err := porcupine.VisualizePath(model, info, vp); err == nil {
		fmt.Printf("porcupine visualization written to %s\n", vp)
	} else {
		fmt.Printf("porcupine visualization failed: %v\n", err)
	}
}
