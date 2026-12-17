// Command clientgo-e2e exercises Tenon with the real Kubernetes Go client: dynamic client,
// dynamic shared informers, raw watches, watch-list (sendInitialEvents) and reflector 410 recovery.
// It is driven by ./smoke.sh clientgo, which starts (and restarts) a `tenon node` and passes
// the flags this program needs. Each check prints PASS/FAIL, and the process exits non-zero if any
// check fails.
package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"
)

const (
	tenonGroupVersion = "tenon.io/v1"
	tenonNS           = "demo"
	tenonPlural       = "widgets"
	tenonGroup        = "demo.tenon.io"
	tenonAPIVersion   = "demo.tenon.io/v1"
	tenonKind         = "Widget"
	tenonListKind     = "WidgetList"
)

var (
	kubeconfig  = flag.String("kubeconfig", "", "kubeconfig path")
	phase       = flag.String("phase", "main", "main | watchlist | expired")
	restartCmd  = flag.String("restart-cmd", "", "shell command that restarts tenon node (main phase)")
	timeout     = flag.Duration("timeout", 90*time.Second, "overall timeout per check family")
	requireCBOR = flag.Bool("require-cbor", false, "fail unless CBOR was used on the wire")
)

var (
	widgetGVR = schema.GroupVersionResource{Group: tenonGroup, Version: "v1", Resource: tenonPlural}
	nsGVR     = schema.GroupVersionResource{Group: "tenon.io", Version: "v1", Resource: "tenonnamespaces"}
	trdGVR    = schema.GroupVersionResource{Group: "tenon.io", Version: "v1", Resource: "tenonresourcedefinitions"}
)

// ---------------------------------------------------------------- request recorder

// recorder wraps the REST transport so the test can prove which query parameters the real client
// sent (plain list+watch vs. sendInitialEvents watch-list) and what a watch response status was.
type watchRec struct {
	query  string
	status int
}

// wireRec is one HTTP exchange, kept so the test can prove CBOR was actually negotiated.
type wireRec struct {
	method, path, reqCT, accept, respCT string
	status, watch                       int
}

type recorder struct {
	rt http.RoundTripper
	mu sync.Mutex
	// one entry per watch connection, with the response status that followed the query
	watches []watchRec
	reqs    []wireRec
	in, out int64
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	q := req.URL.Query()
	isWatch := q.Get("watch") == "true" || q.Get("watch") == "1"
	resp, err := r.rt.RoundTrip(req)
	status, ct := 0, ""
	if resp != nil {
		status, ct = resp.StatusCode, resp.Header.Get("Content-Type")
	}
	r.mu.Lock()
	r.reqs = append(r.reqs, wireRec{
		method: req.Method, path: req.URL.Path, reqCT: req.Header.Get("Content-Type"),
		accept: req.Header.Get("Accept"), respCT: ct, status: status, watch: boolInt(isWatch),
	})
	if req.ContentLength > 0 {
		r.in += req.ContentLength
	}
	if resp != nil && resp.ContentLength > 0 {
		r.out += resp.ContentLength
	}
	if isWatch {
		r.watches = append(r.watches, watchRec{query: req.URL.RawQuery, status: status})
	}
	r.mu.Unlock()
	return resp, err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// checkCBORWire fails unless every request for a Tenon resource offered CBOR, every response used
// the CBOR media type (cbor-seq for streams, cbor for a single item or a Status error), and every
// write body was CBOR apart from patches, which stay JSON (KEP-4222).
func checkCBORWire(rec *recorder) error {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	data := 0
	for _, w := range rec.reqs {
		if !strings.Contains(w.path, "/widgets") && !strings.Contains(w.path, "tenonnamespaces") &&
			!strings.Contains(w.path, "tenonresourcedefinitions") {
			continue
		}
		if !strings.Contains(w.accept, "application/cbor") {
			return fmt.Errorf("%s %s Accept=%q does not offer CBOR", w.method, w.path, w.accept)
		}
		switch {
		case w.method == "POST" || w.method == "PUT":
			if w.reqCT != "application/cbor" {
				return fmt.Errorf("%s %s request Content-Type=%q, want application/cbor", w.method, w.path, w.reqCT)
			}
		case w.method == "PATCH":
			if !strings.Contains(w.reqCT, "patch") {
				return fmt.Errorf("PATCH %s request Content-Type=%q, want a JSON patch type", w.path, w.reqCT)
			}
		}
		// Restarting the server can interrupt a watch before any HTTP response.
		// Check its request above, but count only actual responses as evidence.
		if w.status == 0 {
			continue
		}
		data++
		want := "application/cbor"
		if w.watch == 1 && w.status == 200 {
			want = "application/cbor-seq"
		}
		if w.respCT != want {
			return fmt.Errorf("%s %s status %d response Content-Type=%q, want %s", w.method, w.path, w.status, w.respCT, want)
		}
	}
	if data < 10 {
		return fmt.Errorf("only %d Tenon resource responses observed", data)
	}
	return nil
}

func (r *recorder) transfer() (int64, int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.in, r.out
}

func (r *recorder) snapshotWatchQueries() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.watches))
	for _, w := range r.watches {
		out = append(out, w.query)
	}
	return out
}

func (r *recorder) hasWatchParam(param string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, w := range r.watches {
		if strings.Contains(w.query, param) {
			return true
		}
	}
	return false
}

func (r *recorder) hasWatchParamStatus(param string, status int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, w := range r.watches {
		if w.status == status && strings.Contains(w.query, param) {
			return true
		}
	}
	return false
}

func (r *recorder) watchCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.watches)
}

func (r *recorder) sawWatchStatus(status int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, w := range r.watches {
		if w.status == status {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- check harness

type harness struct {
	failed int
}

func (h *harness) check(name string, fn func() error) {
	start := time.Now()
	err := fn()
	if err != nil {
		h.failed++
		fmt.Printf("FAIL %-46s %v\n", name, err)
	} else {
		fmt.Printf("PASS %-46s %s\n", name, time.Since(start).Round(time.Millisecond))
	}
}

func waitFor(what string, d time.Duration, fn func() (bool, string)) error {
	deadline := time.Now().Add(d)
	last := "not checked"
	for {
		ok, msg := fn()
		if ok {
			return nil
		}
		last = msg
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not converge within %s: %s", what, d, last)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// ---------------------------------------------------------------- object helpers

func widget(name, label string, n int64, finalizers ...string) *unstructured.Unstructured {
	meta := map[string]interface{}{"name": name}
	if label != "" {
		meta["labels"] = map[string]interface{}{"app": label}
	}
	if len(finalizers) > 0 {
		fs := make([]interface{}, len(finalizers))
		for i, f := range finalizers {
			fs[i] = f
		}
		meta["finalizers"] = fs
	}
	u := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": tenonAPIVersion,
		"kind":       tenonKind,
		"metadata":   meta,
		"spec":       map[string]interface{}{"n": n},
	}}
	u.SetGroupVersionKind(schema.GroupVersionKind{Group: tenonGroup, Version: "v1", Kind: tenonKind})
	return u
}

func specN(u *unstructured.Unstructured) int64 {
	n, _, _ := unstructured.NestedInt64(u.Object, "spec", "n")
	return n
}

func nameOf(o interface{}) string {
	switch v := o.(type) {
	case *unstructured.Unstructured:
		return v.GetName()
	case runtime.Object:
		if u, ok := v.(*unstructured.Unstructured); ok {
			return u.GetName()
		}
	}
	return fmt.Sprintf("%T", o)
}

func nsObject(name string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": tenonGroupVersion,
		"kind":       "TenonNamespace",
		"metadata":   map[string]interface{}{"name": name},
	}}
	u.SetGroupVersionKind(schema.GroupVersionKind{Group: "tenon.io", Version: "v1", Kind: "TenonNamespace"})
	return u
}

func trdObject() *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": tenonGroupVersion,
		"kind":       "TenonResourceDefinition",
		"metadata":   map[string]interface{}{"name": tenonPlural + "." + tenonGroup},
		"spec": map[string]interface{}{
			"group": tenonGroup,
			"scope": "Namespaced",
			"names": map[string]interface{}{
				"plural":   tenonPlural,
				"singular": "widget",
				"kind":     tenonKind,
				"listKind": tenonListKind,
			},
			"versions": []interface{}{
				map[string]interface{}{"name": "v1", "served": true, "storage": true},
			},
		},
	}}
	u.SetGroupVersionKind(schema.GroupVersionKind{Group: "tenon.io", Version: "v1", Kind: "TenonResourceDefinition"})
	return u
}

// setup creates the namespace and TRD idempotently. A 409 AlreadyExists is fine (another phase may
// have created them); everything else is fatal.
func setup(ctx context.Context, dyn dynamic.Interface) error {
	_, err := dyn.Resource(nsGVR).Create(ctx, nsObject(tenonNS), metav1.CreateOptions{})
	if err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create TenonNamespace: %w", err)
	}
	_, err = dyn.Resource(trdGVR).Create(ctx, trdObject(), metav1.CreateOptions{})
	if err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create TenonResourceDefinition: %w", err)
	}
	return nil
}

func widgets(dyn dynamic.Interface) dynamic.ResourceInterface {
	return dyn.Resource(widgetGVR).Namespace(tenonNS)
}

// ---------------------------------------------------------------- checks: discovery

func checkDiscovery(cfg *rest.Config) error {
	dc, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return err
	}
	groups, resources, err := dc.ServerGroupsAndResources()
	if err != nil {
		// Partial discovery failures are still a failure here: Tenon must serve every group it
		// advertises. Report the error but keep inspecting what came back.
		if len(resources) == 0 {
			return fmt.Errorf("ServerGroupsAndResources: %w", err)
		}
		return fmt.Errorf("ServerGroupsAndResources partial: %w", err)
	}
	var groupNames []string
	for _, g := range groups {
		groupNames = append(groupNames, g.Name)
	}
	want := map[schema.GroupVersionResource]bool{
		{Group: "tenon.io", Version: "v1", Resource: "tenonnamespaces"}:          false,
		{Group: "tenon.io", Version: "v1", Resource: "tenonresourcedefinitions"}: false,
		{Group: tenonGroup, Version: "v1", Resource: tenonPlural}:                false,
	}
	for _, rl := range resources {
		gv, err := schema.ParseGroupVersion(rl.GroupVersion)
		if err != nil {
			return fmt.Errorf("bad groupVersion %q: %w", rl.GroupVersion, err)
		}
		for _, r := range rl.APIResources {
			gvr := gv.WithResource(r.Name)
			if _, ok := want[gvr]; ok {
				want[gvr] = true
				if r.Kind != tenonKind && r.Name == tenonPlural {
					return fmt.Errorf("%s has kind %q", gvr, r.Kind)
				}
				hasWatch := false
				for _, v := range r.Verbs {
					hasWatch = hasWatch || v == "watch"
				}
				if !hasWatch {
					return fmt.Errorf("%s does not advertise watch", gvr)
				}
			}
		}
	}
	for gvr, found := range want {
		if !found {
			return fmt.Errorf("discovery did not list %s (groups: %s)", gvr, strings.Join(groupNames, ","))
		}
	}
	// kubectl/client-go discovery also hits /api and /version; both must decode.
	if _, err := dc.ServerVersion(); err != nil {
		return fmt.Errorf("ServerVersion: %w", err)
	}
	return nil
}

// ---------------------------------------------------------------- checks: CRUD

func checkCRUD(ctx context.Context, dyn dynamic.Interface) error {
	w := widgets(dyn)
	// Fresh start for the object-level checks.
	_ = w.DeleteCollection(ctx, metav1.DeleteOptions{}, metav1.ListOptions{})
	created, err := w.Create(ctx, widget("crud-1", "web", 1), metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("create: %w", err)
	}
	if created.GetUID() == "" || created.GetResourceVersion() == "" {
		return fmt.Errorf("create returned empty uid/resourceVersion")
	}
	// generateName is what controllers use for owned children.
	gen := widget("", "web", 7)
	gen.SetGenerateName("generated-")
	gen, err = w.Create(ctx, gen, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("create with generateName: %w", err)
	}
	if !strings.HasPrefix(gen.GetName(), "generated-") {
		return fmt.Errorf("generateName produced %q", gen.GetName())
	}
	if err := w.Delete(ctx, gen.GetName(), metav1.DeleteOptions{}); err != nil {
		return fmt.Errorf("delete generated object: %w", err)
	}
	got, err := w.Get(ctx, "crud-1", metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("get: %w", err)
	}
	if specN(got) != 1 {
		return fmt.Errorf("get spec.n = %d, want 1", specN(got))
	}
	// Update with the current RV: succeeds.
	upd := got.DeepCopy()
	_ = unstructured.SetNestedField(upd.Object, int64(2), "spec", "n")
	updated, err := w.Update(ctx, upd, metav1.UpdateOptions{})
	if err != nil {
		return fmt.Errorf("update: %w", err)
	}
	if updated.GetResourceVersion() == got.GetResourceVersion() {
		return fmt.Errorf("update did not advance resourceVersion")
	}
	// Stale RV: conflict.
	_, err = w.Update(ctx, got, metav1.UpdateOptions{})
	if !apierrors.IsConflict(err) {
		return fmt.Errorf("stale update: want 409 Conflict, got %v", err)
	}
	// JSON patch with a test op.
	patched, err := w.Patch(ctx, "crud-1", types.JSONPatchType,
		[]byte(`[{"op":"test","path":"/spec/n","value":2},{"op":"replace","path":"/spec/n","value":3}]`),
		metav1.PatchOptions{})
	if err != nil {
		return fmt.Errorf("json patch: %w", err)
	}
	if specN(patched) != 3 {
		return fmt.Errorf("json patch spec.n = %d, want 3", specN(patched))
	}
	// Merge patch.
	patched, err = w.Patch(ctx, "crud-1", types.MergePatchType, []byte(`{"spec":{"n":4},"metadata":{"labels":{"app":"api"}}}`), metav1.PatchOptions{})
	if err != nil {
		return fmt.Errorf("merge patch: %w", err)
	}
	if specN(patched) != 4 || patched.GetLabels()["app"] != "api" {
		return fmt.Errorf("merge patch did not apply: n=%d labels=%v", specN(patched), patched.GetLabels())
	}
	// Selector list/field selector/list pagination need a few more objects.
	for i := 0; i < 4; i++ {
		if _, err := w.Create(ctx, widget(fmt.Sprintf("page-%d", i), "page", int64(i)), metav1.CreateOptions{}); err != nil {
			return fmt.Errorf("create page-%d: %w", i, err)
		}
	}
	if _, err := w.Create(ctx, widget("sel-other", "other", 9), metav1.CreateOptions{}); err != nil {
		return fmt.Errorf("create sel-other: %w", err)
	}
	l, err := w.List(ctx, metav1.ListOptions{LabelSelector: "app=page"})
	if err != nil {
		return fmt.Errorf("label selector list: %w", err)
	}
	if len(l.Items) != 4 {
		return fmt.Errorf("label selector list got %d items, want 4", len(l.Items))
	}
	for _, it := range l.Items {
		if it.GetLabels()["app"] != "page" {
			return fmt.Errorf("label selector leaked %s", it.GetName())
		}
	}
	l, err = w.List(ctx, metav1.ListOptions{FieldSelector: "metadata.name=crud-1"})
	if err != nil {
		return fmt.Errorf("field selector list: %w", err)
	}
	if len(l.Items) != 1 || l.Items[0].GetName() != "crud-1" {
		return fmt.Errorf("field selector got %d items", len(l.Items))
	}
	// Real client pagination: limit=2, follow continue until exhausted.
	seen := map[string]bool{}
	continueToken := ""
	pages := 0
	for {
		page, err := w.List(ctx, metav1.ListOptions{Limit: 2, Continue: continueToken})
		if err != nil {
			return fmt.Errorf("paged list: %w", err)
		}
		pages++
		for _, it := range page.Items {
			if seen[it.GetName()] {
				return fmt.Errorf("pagination returned %s twice", it.GetName())
			}
			seen[it.GetName()] = true
		}
		continueToken = page.GetContinue()
		if continueToken == "" {
			break
		}
		if pages > 20 {
			return fmt.Errorf("pagination did not terminate")
		}
	}
	if len(seen) < 6 || pages < 3 {
		return fmt.Errorf("pagination saw %d items in %d pages", len(seen), pages)
	}
	// Deletion with a finalizer: delete sets deletionTimestamp, object stays until the
	// finalizer is removed by an update.
	fin := widget("fin-1", "", 0, "example.com/hold")
	fin, err = w.Create(ctx, fin, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("create finalizer object: %w", err)
	}
	if err := w.Delete(ctx, "fin-1", metav1.DeleteOptions{}); err != nil {
		return fmt.Errorf("delete finalizer object: %w", err)
	}
	got, err = w.Get(ctx, "fin-1", metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("get while finalizing: %w", err)
	}
	if got.GetDeletionTimestamp() == nil {
		return fmt.Errorf("stored object has no deletionTimestamp")
	}
	got.SetFinalizers(nil)
	if _, err := w.Update(ctx, got, metav1.UpdateOptions{}); err != nil {
		return fmt.Errorf("remove finalizer: %w", err)
	}
	if _, err := w.Get(ctx, "fin-1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		return fmt.Errorf("object still present after finalizer removal: %v", err)
	}
	// Plain delete.
	if err := w.Delete(ctx, "crud-1", metav1.DeleteOptions{}); err != nil {
		return fmt.Errorf("delete: %w", err)
	}
	if _, err := w.Get(ctx, "crud-1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		return fmt.Errorf("deleted object still present: %v", err)
	}
	return nil
}

// ---------------------------------------------------------------- checks: raw watch

// checkRawWatch lists, then starts a real client-go watch at the list RV, verifies create/update/
// delete events and that allowWatchBookmarks produces BOOKMARK events.
func checkRawWatch(ctx context.Context, dyn dynamic.Interface) error {
	w := widgets(dyn)
	_ = w.DeleteCollection(ctx, metav1.DeleteOptions{}, metav1.ListOptions{})
	l, err := w.List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list: %w", err)
	}
	rv := l.GetResourceVersion()
	if rv == "" {
		return fmt.Errorf("list has no resourceVersion")
	}
	wi, err := w.Watch(ctx, metav1.ListOptions{ResourceVersion: rv, AllowWatchBookmarks: true, TimeoutSeconds: int64ptr(20)})
	if err != nil {
		return fmt.Errorf("watch from list rv: %w", err)
	}
	defer wi.Stop()
	// Create: ADDED.
	if _, err := w.Create(ctx, widget("watch-1", "", 1), metav1.CreateOptions{}); err != nil {
		return err
	}
	o, err := expectEvent(ctx, wi, watch.Added, "watch-1", 10*time.Second)
	if err != nil {
		return fmt.Errorf("create event: %w", err)
	}
	// Update: MODIFIED with the new value.
	_ = unstructured.SetNestedField(o.Object, int64(2), "spec", "n")
	if _, err := w.Update(ctx, o, metav1.UpdateOptions{}); err != nil {
		return err
	}
	if _, err := expectEvent(ctx, wi, watch.Modified, "watch-1", 10*time.Second); err != nil {
		return fmt.Errorf("update event: %w", err)
	}
	// Bookmark: Tenon is configured with --bookmark-interval 200ms.
	if err := expectBookmark(ctx, wi, 10*time.Second); err != nil {
		return fmt.Errorf("bookmark: %w", err)
	}
	// Delete: DELETED.
	if err := w.Delete(ctx, "watch-1", metav1.DeleteOptions{}); err != nil {
		return err
	}
	if _, err := expectEvent(ctx, wi, watch.Deleted, "watch-1", 10*time.Second); err != nil {
		return fmt.Errorf("delete event: %w", err)
	}
	return nil
}

func expectEvent(ctx context.Context, wi watch.Interface, typ watch.EventType, name string, d time.Duration) (*unstructured.Unstructured, error) {
	deadline := time.After(d)
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline:
			return nil, fmt.Errorf("timed out waiting for %s %s", typ, name)
		case ev, ok := <-wi.ResultChan():
			if !ok {
				return nil, fmt.Errorf("watch closed while waiting for %s %s", typ, name)
			}
			if ev.Type != typ {
				continue
			}
			u, ok := ev.Object.(*unstructured.Unstructured)
			if !ok {
				continue
			}
			if name == "" || u.GetName() == name {
				return u, nil
			}
		}
	}
}

func expectBookmark(ctx context.Context, wi watch.Interface, d time.Duration) error {
	deadline := time.After(d)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline:
			return fmt.Errorf("no BOOKMARK event in %s", d)
		case ev, ok := <-wi.ResultChan():
			if !ok {
				return fmt.Errorf("watch closed before BOOKMARK")
			}
			if ev.Type == watch.Bookmark {
				return nil
			}
		}
	}
}

// ---------------------------------------------------------------- checks: informer

type eventLog struct {
	mu      sync.Mutex
	adds    map[string]int
	updates map[string]int
	deletes map[string]int
	total   int
}

func newEventLog() *eventLog {
	return &eventLog{adds: map[string]int{}, updates: map[string]int{}, deletes: map[string]int{}}
}

func (e *eventLog) add(o interface{}) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.adds[nameOf(o)]++
	e.total++
}

func (e *eventLog) update(o, _ interface{}) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.updates[nameOf(o)]++
	e.total++
}

func (e *eventLog) del(o interface{}) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.deletes[nameOf(o)]++
	e.total++
}

func (e *eventLog) snapshot() (map[string]int, map[string]int, map[string]int, int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	cp := func(m map[string]int) map[string]int {
		out := make(map[string]int, len(m))
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	return cp(e.adds), cp(e.updates), cp(e.deletes), e.total
}

// cacheNames returns name -> spec.n for the informer store.
func cacheNames(inf cache.SharedIndexInformer) map[string]int64 {
	out := map[string]int64{}
	for _, o := range inf.GetStore().List() {
		if u, ok := o.(*unstructured.Unstructured); ok {
			out[u.GetName()] = specN(u)
		}
	}
	return out
}

func sameCache(got map[string]int64, want map[string]int64) string {
	if len(got) != len(want) {
		return fmt.Sprintf("cache has %d objects, want %d (%v vs %v)", len(got), len(want), sortedKeys(got), sortedKeys(want))
	}
	for k, v := range want {
		g, ok := got[k]
		if !ok {
			return fmt.Sprintf("cache missing %s", k)
		}
		if g != v {
			return fmt.Sprintf("cache %s spec.n=%d, want %d", k, g, v)
		}
	}
	return ""
}

func sortedKeys(m map[string]int64) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// checkInformer runs one dynamic shared informer (optionally label-filtered) through N creates,
// updates and deletes, and verifies the cache converges exactly and handlers saw the events.
func checkInformer(ctx context.Context, dyn dynamic.Interface, labelSelector, prefix string) error {
	w := widgets(dyn)
	_ = w.DeleteCollection(ctx, metav1.DeleteOptions{}, metav1.ListOptions{LabelSelector: "app=" + prefix})
	// Seed state so the informer's initial list is non-empty.
	for i := 0; i < 3; i++ {
		if _, err := w.Create(ctx, widget(fmt.Sprintf("%s-seed-%d", prefix, i), prefix, int64(i)), metav1.CreateOptions{}); err != nil {
			return fmt.Errorf("seed: %w", err)
		}
	}
	// Objects the filtered informer must never
	outside := []string{}
	if labelSelector != "" {
		for i := 0; i < 2; i++ {
			n := fmt.Sprintf("%s-outside-%d", prefix, i)
			outside = append(outside, n)
			if _, err := w.Create(ctx, widget(n, "outside", 100+int64(i)), metav1.CreateOptions{}); err != nil {
				return fmt.Errorf("outside seed: %w", err)
			}
		}
	}
	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(dyn, 0, tenonNS, func(o *metav1.ListOptions) {
		if labelSelector != "" {
			o.LabelSelector = labelSelector
		}
	})
	inf := factory.ForResource(widgetGVR).Informer()
	log := newEventLog()
	_, _ = inf.AddEventHandler(cache.ResourceEventHandlerFuncs{AddFunc: log.add, UpdateFunc: log.update, DeleteFunc: log.del})
	stop := make(chan struct{})
	defer close(stop)
	factory.Start(stop)
	syncCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if !cache.WaitForCacheSync(syncCtx.Done(), inf.HasSynced) {
		return fmt.Errorf("informer did not sync")
	}
	if got := cacheNames(inf); len(got) != 3 {
		return fmt.Errorf("initial cache has %d objects, want 3", len(got))
	}

	const n = 6
	want := map[string]int64{}
	for i := 0; i < 3; i++ {
		want[fmt.Sprintf("%s-seed-%d", prefix, i)] = int64(i)
	}
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("%s-new-%d", prefix, i)
		if _, err := w.Create(ctx, widget(name, prefix, int64(10+i)), metav1.CreateOptions{}); err != nil {
			return fmt.Errorf("create %s: %w", name, err)
		}
		want[name] = int64(10 + i)
	}
	// Update every other new object.
	updated := []string{}
	for i := 0; i < n; i += 2 {
		name := fmt.Sprintf("%s-new-%d", prefix, i)
		o, err := w.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		_ = unstructured.SetNestedField(o.Object, int64(50+i), "spec", "n")
		if _, err := w.Update(ctx, o, metav1.UpdateOptions{}); err != nil {
			return fmt.Errorf("update %s: %w", name, err)
		}
		want[name] = int64(50 + i)
		updated = append(updated, name)
	}
	// Delete two of the seeds.
	deleted := []string{}
	for i := 0; i < 2; i++ {
		name := fmt.Sprintf("%s-seed-%d", prefix, i)
		if err := w.Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
			return fmt.Errorf("delete %s: %w", name, err)
		}
		delete(want, name)
		deleted = append(deleted, name)
	}
	if err := waitFor("informer cache", 15*time.Second, func() (bool, string) {
		msg := sameCache(cacheNames(inf), want)
		return msg == "", msg
	}); err != nil {
		return err
	}
	// Handlers: every seeded object was observed at least once via Add (initial list or later).
	// The informer updates its index before it queues the listener notification, so the cache can
	// already be converged while the handler goroutine has not run yet: wait for it.
	if err := waitFor("handler events", 5*time.Second, func() (bool, string) {
		adds, updates, dels, _ := log.snapshot()
		for i := 0; i < 3; i++ {
			name := fmt.Sprintf("%s-seed-%d", prefix, i)
			if adds[name] == 0 {
				return false, "no add for " + name
			}
		}
		for _, name := range deleted {
			if dels[name] == 0 {
				return false, "no delete for " + name
			}
		}
		for _, name := range updated {
			if updates[name] == 0 {
				return false, "no update for " + name
			}
		}
		for name := range want {
			if adds[name] == 0 && updates[name] == 0 {
				return false, "no event for " + name
			}
		}
		return true, ""
	}); err != nil {
		return err
	}
	adds, updates, dels, total := log.snapshot()
	for _, name := range outside {
		if _, ok := cacheNames(inf)[name]; ok {
			return fmt.Errorf("filtered informer cached out-of-selector object %s", name)
		}
		if adds[name]+updates[name]+dels[name] != 0 {
			return fmt.Errorf("filtered informer delivered events for %s", name)
		}
	}
	if total < 3+n+len(updated)+len(deleted) {
		return fmt.Errorf("only %d handler events for at least %d changes", total, 3+n+len(updated)+len(deleted))
	}
	return nil
}

// ---------------------------------------------------------------- checks: restart

// checkRestart keeps an informer running, restarts Tenon through the script-supplied command, then
// changes objects and verifies the reflector re-lists/re-watches and the cache converges.
func checkRestart(ctx context.Context, dyn dynamic.Interface, rec *recorder, restart string) error {
	w := widgets(dyn)
	_ = w.DeleteCollection(ctx, metav1.DeleteOptions{}, metav1.ListOptions{LabelSelector: "app=restart"})
	if _, err := w.Create(ctx, widget("restart-before", "restart", 1), metav1.CreateOptions{}); err != nil {
		return err
	}
	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(dyn, 0, tenonNS, func(o *metav1.ListOptions) {
		o.LabelSelector = "app=restart"
	})
	inf := factory.ForResource(widgetGVR).Informer()
	log := newEventLog()
	_, _ = inf.AddEventHandler(cache.ResourceEventHandlerFuncs{AddFunc: log.add, UpdateFunc: log.update, DeleteFunc: log.del})
	stop := make(chan struct{})
	defer close(stop)
	factory.Start(stop)
	syncCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if !cache.WaitForCacheSync(syncCtx.Done(), inf.HasSynced) {
		return fmt.Errorf("informer did not sync")
	}
	if _, ok := cacheNames(inf)["restart-before"]; !ok {
		return fmt.Errorf("cache missing restart-before before restart")
	}
	watchesBefore := rec.watchCount()
	out, err := exec.CommandContext(ctx, "bash", "-c", restart).CombinedOutput()
	if err != nil {
		return fmt.Errorf("restart command: %w: %s", err, out)
	}
	// The restart command waits for healthz. The reflector may need a moment to notice the closed
	// watch and reconnect; do changes after that, and also prove a new watch was opened.
	if err := waitFor("watch re-established", 20*time.Second, func() (bool, string) {
		return rec.watchCount() > watchesBefore, fmt.Sprintf("watches %d -> %d", watchesBefore, rec.watchCount())
	}); err != nil {
		return err
	}
	want := map[string]int64{"restart-before": 1}
	for i := 0; i < 4; i++ {
		name := fmt.Sprintf("restart-after-%d", i)
		if _, err := w.Create(ctx, widget(name, "restart", int64(i+2)), metav1.CreateOptions{}); err != nil {
			return fmt.Errorf("post-restart create: %w", err)
		}
		want[name] = int64(i + 2)
	}
	// Update the pre-restart object and delete one post-restart object.
	o, err := w.Get(ctx, "restart-before", metav1.GetOptions{})
	if err != nil {
		return err
	}
	_ = unstructured.SetNestedField(o.Object, int64(99), "spec", "n")
	if _, err := w.Update(ctx, o, metav1.UpdateOptions{}); err != nil {
		return err
	}
	want["restart-before"] = 99
	if err := w.Delete(ctx, "restart-after-3", metav1.DeleteOptions{}); err != nil {
		return err
	}
	delete(want, "restart-after-3")
	if err := waitFor("cache after restart", 20*time.Second, func() (bool, string) {
		msg := sameCache(cacheNames(inf), want)
		return msg == "", msg
	}); err != nil {
		return err
	}
	// Same race as checkInformer: wait for the listener goroutine, not just the index.
	if err := waitFor("handlers after restart", 5*time.Second, func() (bool, string) {
		adds, _, dels, _ := log.snapshot()
		if adds["restart-after-0"] == 0 {
			return false, "no post-restart create"
		}
		if dels["restart-after-3"] == 0 {
			return false, "no post-restart delete"
		}
		return true, ""
	}); err != nil {
		return err
	}
	return nil
}

// ---------------------------------------------------------------- checks: watch-list

// checkWatchList exercises sendInitialEvents + NotOlderThan the way client-go's WatchListClient
// does: current state as ADDED events, then a BOOKMARK annotated k8s.io/initial-events-end.
func checkWatchList(ctx context.Context, dyn dynamic.Interface, rec *recorder) error {
	w := widgets(dyn)
	_ = w.DeleteCollection(ctx, metav1.DeleteOptions{}, metav1.ListOptions{LabelSelector: "app=watchlist"})
	want := map[string]bool{}
	for i := 0; i < 4; i++ {
		name := fmt.Sprintf("wl-%d", i)
		if _, err := w.Create(ctx, widget(name, "watchlist", int64(i)), metav1.CreateOptions{}); err != nil {
			return err
		}
		want[name] = true
	}
	tenon := true
	wi, err := w.Watch(ctx, metav1.ListOptions{
		SendInitialEvents:    &tenon,
		ResourceVersionMatch: metav1.ResourceVersionMatchNotOlderThan,
		AllowWatchBookmarks:  true,
		TimeoutSeconds:       int64ptr(20),
	})
	if err != nil {
		return fmt.Errorf("watch-list: %w", err)
	}
	defer wi.Stop()
	seen := map[string]bool{}
	deadline := time.After(15 * time.Second)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline:
			return fmt.Errorf("watch-list did not finish: saw %v", seen)
		case ev, ok := <-wi.ResultChan():
			if !ok {
				return fmt.Errorf("watch-list closed: saw %v", seen)
			}
			if ev.Type == watch.Error {
				return fmt.Errorf("watch-list ERROR: %v", ev.Object)
			}
			u, ok := ev.Object.(*unstructured.Unstructured)
			if !ok {
				continue
			}
			if ev.Type == watch.Bookmark {
				if u.GetAnnotations()["k8s.io/initial-events-end"] == "true" {
					for name := range want {
						if !seen[name] {
							return fmt.Errorf("initial-events-end bookmark before seeing %s", name)
						}
					}
					if !rec.hasWatchParamStatus("sendInitialEvents=true", 200) {
						return fmt.Errorf("recorder saw no successful sendInitialEvents=true watch request")
					}
					return nil
				}
				continue
			}
			if ev.Type != watch.Added {
				return fmt.Errorf("watch-list initial event was %s, want ADDED", ev.Type)
			}
			seen[u.GetName()] = true
		}
	}
}

// checkWatchListInformer is the end-to-end proof: the real dynamic informer with the client-go
// WatchListClient feature gate enabled (KUBE_FEATURE_WatchListClient=true) must still converge.
func checkWatchListInformer(ctx context.Context, dyn dynamic.Interface, rec *recorder) error {
	before := rec.watchCount()
	if err := checkInformer(ctx, dyn, "app=wlrun", "wlrun"); err != nil {
		return err
	}
	if rec.watchCount() <= before {
		return fmt.Errorf("informer opened no new watch")
	}
	if !rec.hasWatchParamStatus("sendInitialEvents=true", 200) {
		return fmt.Errorf("KUBE_FEATURE_WatchListClient=true but no successful sendInitialEvents watch request")
	}
	return nil
}

// ---------------------------------------------------------------- checks: 410 / expired

// checkExpired verifies the raw 410 contract and that a real client-go reflector recovers by
// re-listing. The script runs Tenon with a short --tombstone-retention for this phase.
func checkExpired(ctx context.Context, dyn dynamic.Interface, rec *recorder) error {
	w := widgets(dyn)
	_ = w.DeleteCollection(ctx, metav1.DeleteOptions{}, metav1.ListOptions{LabelSelector: "app=expired"})
	for i := 0; i < 3; i++ {
		if _, err := w.Create(ctx, widget(fmt.Sprintf("exp-old-%d", i), "expired", int64(i)), metav1.CreateOptions{}); err != nil {
			return err
		}
	}
	l, err := w.List(ctx, metav1.ListOptions{LabelSelector: "app=expired"})
	if err != nil {
		return err
	}
	oldRV := l.GetResourceVersion()
	// Advance history past the retention horizon.
	for i := 0; i < 20; i++ {
		if _, err := w.Create(ctx, widget(fmt.Sprintf("exp-new-%d", i), "expired", int64(100+i)), metav1.CreateOptions{}); err != nil {
			return err
		}
	}
	time.Sleep(2 * time.Second)
	wi, err := w.Watch(ctx, metav1.ListOptions{ResourceVersion: oldRV, AllowWatchBookmarks: true})
	if err == nil {
		wi.Stop()
		return fmt.Errorf("watch from expired rv %s was accepted, want 410", oldRV)
	}
	if !apierrors.IsResourceExpired(err) {
		if st, ok := err.(apierrors.APIStatus); !ok || st.Status().Code != 410 {
			return fmt.Errorf("expired watch error = %v, want 410 Expired", err)
		}
	}
	// A watch that is accepted may instead deliver an ERROR event with status 410 (Tenon's
	// catch-up path does this when history disappears mid-scan). Accept that shape too.
	if !rec.sawWatchStatus(410) && !apierrors.IsResourceExpired(err) {
		return fmt.Errorf("recorder saw no 410 watch response (statuses %v)", rec.watchStatuses())
	}

	// Real reflector with a deliberately stale snapshot as its first List: it must watch from
	// that old RV, receive 410, re-list and converge. (The client-go v0.37 WatchListClient gate is
	// on by default, so the script runs this phase with KUBE_FEATURE_WatchListClient=false to force
	// the classic list+watch reflector path.)
	base := w
	staleOpts := metav1.ListOptions{LabelSelector: "app=expired"}
	stale, err := base.List(ctx, staleOpts)
	if err != nil {
		return err
	}
	staleRV := stale.GetResourceVersion()
	// Advance the server's history past the retention horizon while the reflector's snapshot is
	// now stale.
	for i := 20; i < 30; i++ {
		if _, err := w.Create(ctx, widget(fmt.Sprintf("exp-new-%d", i), "expired", int64(100+i)), metav1.CreateOptions{}); err != nil {
			return err
		}
	}
	time.Sleep(2 * time.Second)

	staleStore := cache.NewStore(cache.MetaNamespaceKeyFunc)
	var mu sync.Mutex
	first := true
	listCalls := 0
	lw := &cache.ListWatch{
		ListFunc: func(opts metav1.ListOptions) (runtime.Object, error) {
			opts.LabelSelector = "app=expired"
			mu.Lock()
			listCalls++
			isFirst := first
			first = false
			mu.Unlock()
			if isFirst {
				return stale.DeepCopy(), nil
			}
			return base.List(ctx, opts)
		},
		WatchFunc: func(opts metav1.ListOptions) (watch.Interface, error) {
			opts.LabelSelector = "app=expired"
			return base.Watch(ctx, opts)
		},
	}
	stop := make(chan struct{})
	defer close(stop)
	reflector := cache.NewReflector(lw, &unstructured.Unstructured{}, staleStore, 0)
	go reflector.Run(stop)
	want := map[string]bool{}
	for i := 0; i < 3; i++ {
		want[fmt.Sprintf("exp-old-%d", i)] = true
	}
	for i := 0; i < 30; i++ {
		want[fmt.Sprintf("exp-new-%d", i)] = true
	}
	if err := waitFor("reflector relist after 410", 20*time.Second, func() (bool, string) {
		got := map[string]bool{}
		for _, o := range staleStore.List() {
			if u, ok := o.(*unstructured.Unstructured); ok {
				got[u.GetName()] = true
			}
		}
		if len(got) != len(want) {
			return false, fmt.Sprintf("store has %d objects, want %d", len(got), len(want))
		}
		for name := range want {
			if !got[name] {
				return false, fmt.Sprintf("store missing %s", name)
			}
		}
		return true, ""
	}); err != nil {
		return fmt.Errorf("%w [listCalls=%d watchQueries=%v watchStatuses=%v]", err, listCalls, rec.snapshotWatchQueries(), rec.watchStatuses())
	}
	if listCalls < 2 {
		return fmt.Errorf("reflector listed %d times, want a re-list", listCalls)
	}
	if !rec.sawWatchStatus(410) {
		return fmt.Errorf("reflector never received a 410 watch response (statuses %v)", rec.watchStatuses())
	}
	if !rec.hasWatchParam("resourceVersion=" + staleRV) {
		return fmt.Errorf("reflector did not watch from the stale rv %s", staleRV)
	}

	// Deliberate Tenon difference: a watch-list request does not need history, so an RV below the
	// GC horizon is re-scanned as current state instead of returning 410. Verify that contract.
	initial := true
	wi, err = w.Watch(ctx, metav1.ListOptions{
		SendInitialEvents:    &initial,
		ResourceVersion:      oldRV,
		ResourceVersionMatch: metav1.ResourceVersionMatchNotOlderThan,
		AllowWatchBookmarks:  true,
		TimeoutSeconds:       int64ptr(20),
	})
	if err != nil {
		return fmt.Errorf("watch-list from expired rv: %w", err)
	}
	defer wi.Stop()
	seen := map[string]bool{}
	deadline := time.After(10 * time.Second)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline:
			return fmt.Errorf("watch-list from expired rv did not finish: %d of %d objects", len(seen), len(want))
		case ev, ok := <-wi.ResultChan():
			if !ok {
				return fmt.Errorf("watch-list from expired rv closed: %d of %d objects", len(seen), len(want))
			}
			if ev.Type == watch.Error {
				return fmt.Errorf("watch-list from expired rv returned ERROR: %v", ev.Object)
			}
			u, ok := ev.Object.(*unstructured.Unstructured)
			if !ok {
				continue
			}
			if ev.Type == watch.Bookmark {
				if u.GetAnnotations()["k8s.io/initial-events-end"] != "true" {
					continue
				}
				for name := range want {
					if !seen[name] {
						return fmt.Errorf("watch-list from expired rv missed %s", name)
					}
				}
				return nil
			}
			if ev.Type != watch.Added {
				return fmt.Errorf("watch-list from expired rv sent %s, want ADDED", ev.Type)
			}
			seen[u.GetName()] = true
		}
	}
}

func (r *recorder) watchStatuses() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]int, 0, len(r.watches))
	for _, w := range r.watches {
		out = append(out, w.status)
	}
	return out
}

func int64ptr(v int64) *int64 { return &v }

// ---------------------------------------------------------------- main

func main() {
	flag.Parse()
	if *kubeconfig == "" {
		fmt.Fprintln(os.Stderr, "-kubeconfig is required")
		os.Exit(2)
	}
	cfg, err := clientcmd.BuildConfigFromFlags("", *kubeconfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kubeconfig: %v\n", err)
		os.Exit(2)
	}
	// The suite creates and deletes a few dozen objects; do not let client-side rate limiting
	// masquerade as a server problem.
	cfg.QPS = 200
	cfg.Burst = 400
	rec := &recorder{rt: http.DefaultTransport}
	cfg.Wrap(func(rt http.RoundTripper) http.RoundTripper {
		rec.rt = rt
		return rec
	})
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dynamic client: %v\n", err)
		os.Exit(2)
	}
	if *phase == "watchlist" {
		// Fail loudly if the gate was not actually enabled; otherwise the check would silently
		// exercise the plain list+watch path.
		if os.Getenv("KUBE_FEATURE_WatchListClient") != "true" {
			fmt.Fprintln(os.Stderr, "phase watchlist requires KUBE_FEATURE_WatchListClient=true")
			os.Exit(2)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	h := &harness{}
	if err := setup(ctx, dyn); err != nil {
		fmt.Fprintf(os.Stderr, "setup: %v\n", err)
		os.Exit(1)
	}
	switch *phase {
	case "main":
		h.check("discovery (ServerGroupsAndResources)", func() error { return checkDiscovery(cfg) })
		h.check("dynamic CRUD / conflict / patch / selectors", func() error { return checkCRUD(ctx, dyn) })
		h.check("raw watch resume + bookmarks", func() error { return checkRawWatch(ctx, dyn) })
		h.check("dynamic informer (unfiltered) converges", func() error { return checkInformer(ctx, dyn, "", "inf") })
		h.check("dynamic informer (label selector) converges", func() error { return checkInformer(ctx, dyn, "app=infsel", "infsel") })
		h.check("informers used classic list+watch (gate off)", func() error {
			if rec.hasWatchParam("sendInitialEvents=true") {
				return fmt.Errorf("KUBE_FEATURE_WatchListClient=false but reflector sent sendInitialEvents")
			}
			return nil
		})
		if *restartCmd != "" {
			h.check("informer survives tenon restart", func() error { return checkRestart(ctx, dyn, rec, *restartCmd) })
		}
	case "watchlist":
		h.check("raw watch-list initial events + bookmark", func() error { return checkWatchList(ctx, dyn, rec) })
		h.check("dynamic informer with WatchListClient gate", func() error { return checkWatchListInformer(ctx, dyn, rec) })
	case "expired":
		h.check("410 Gone on stale watch + reflector relist", func() error { return checkExpired(ctx, dyn, rec) })
	default:
		fmt.Fprintf(os.Stderr, "unknown phase %q\n", *phase)
		os.Exit(2)
	}
	if *requireCBOR {
		h.check("CBOR negotiated on the wire", func() error { return checkCBORWire(rec) })
	}
	if *phase == "main" {
		in, out := rec.transfer()
		fmt.Printf("wire: %d requests, %d bytes in, %d bytes out\n", len(rec.reqs), in, out)
	}
	if h.failed > 0 {
		fmt.Printf("%d check(s) FAILED\n", h.failed)
		os.Exit(1)
	}
	fmt.Println("all checks passed")
}
