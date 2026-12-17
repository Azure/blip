// Command ctrlrt-e2e runs a real sigs.k8s.io/controller-runtime manager against Tenon in dev mode.
// It defines three TenonResourceDefinitions (Widget, Part and a lease type in
// coordination.k8s.io), starts a cached manager with a Widget reconciler, and exercises create,
// scale up/down, finalizer deletion, a Tenon restart, a manager restart and leader election. Each
// phase prints PASS/FAIL; the process exits non-zero if any check fails.
// Tenon intentionally has no status subresource and no ownerReference garbage collection, so the
// reconciler writes status with a plain Update and tracks children with a label + finalizer. Those
// differences are asserted (documented) by this suite,
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

const (
	demoGroup  = "demo.tenon.io"
	namespace  = "demo"
	ownerLabel = "demo.tenon.io/widget"
	finalizer  = "demo.tenon.io/part-cleanup"
)

var (
	kubeconfig = flag.String("tenon-kubeconfig", "", "kubeconfig path")
	restartCmd = flag.String("tenon-restart-cmd", "", "shell command that restarts the tenon node")
	timeout    = flag.Duration("tenon-timeout", 150*time.Second, "overall deadline")
	seed       = flag.Int64("tenon-seed", 7, "random seed for widget replicas")
	debug      = flag.Bool("tenon-debug", false, "log controller-runtime internals to stderr")
)

// ------------------------------------------------------------------ hand-written typed scheme

type WidgetSpec struct {
	Replicas int32 `json:"replicas"`
}

type WidgetStatus struct {
	Ready int32 `json:"ready"`
}

type Widget struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              WidgetSpec   `json:"spec,omitempty"`
	Status            WidgetStatus `json:"status,omitempty"`
}

type WidgetList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Widget `json:"items"`
}

type PartSpec struct {
	Widget string `json:"widget,omitempty"`
}

type Part struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              PartSpec `json:"spec,omitempty"`
}

type PartList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Part `json:"items"`
}

// DeepCopyObject is implemented with a JSON round trip: these types are tiny, the suite runs for
// seconds, and it keeps the hand-written scheme free of generated code.
func (in *Widget) DeepCopyObject() runtime.Object {
	out := &Widget{}
	b, _ := json.Marshal(in)
	_ = json.Unmarshal(b, out)
	return out
}

func (in *WidgetList) DeepCopyObject() runtime.Object {
	out := &WidgetList{}
	b, _ := json.Marshal(in)
	_ = json.Unmarshal(b, out)
	return out
}

func (in *Part) DeepCopyObject() runtime.Object {
	out := &Part{}
	b, _ := json.Marshal(in)
	_ = json.Unmarshal(b, out)
	return out
}

func (in *PartList) DeepCopyObject() runtime.Object {
	out := &PartList{}
	b, _ := json.Marshal(in)
	_ = json.Unmarshal(b, out)
	return out
}

func newScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	gv := schema.GroupVersion{Group: demoGroup, Version: "v1"}
	s.AddKnownTypes(gv, &Widget{}, &WidgetList{}, &Part{}, &PartList{})
	metav1.AddToGroupVersion(s, gv)
	_ = corev1.AddToScheme(s)
	return s
}

// ------------------------------------------------------------------ reconciler

type statusProbe struct {
	mu       sync.Mutex
	probed   bool
	works    bool
	probeErr string
}

// WidgetReconciler keeps one Part per requested replica. Tenon has no ownerReference GC, so
// children carry a label and the Widget a finalizer. Status is written with the plain client
// unless the probe proved that Status.Update works.
type WidgetReconciler struct {
	client.Client
	APIReader client.Reader
	Probe     *statusProbe
	Count     *atomic.Int64
}

func (r *WidgetReconciler) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	r.Count.Add(1)
	var w Widget
	if err := r.Get(ctx, req.NamespacedName, &w); err != nil {
		if apierrors.IsNotFound(err) {
			return reconcile.Result{}, nil
		}
		return reconcile.Result{}, err
	}
	if !w.DeletionTimestamp.IsZero() {
		return r.finalize(ctx, req.NamespacedName)
	}
	if !contains(w.Finalizers, finalizer) {
		err := r.mutate(ctx, req.NamespacedName, func(w *Widget) bool {
			if contains(w.Finalizers, finalizer) {
				return false
			}
			w.Finalizers = append(w.Finalizers, finalizer)
			return true
		})
		// Requeue so the follow-up reconcile sees the finalizer and creates Parts.
		return reconcile.Result{RequeueAfter: time.Millisecond}, err
	}

	var parts PartList
	if err := r.List(ctx, &parts, client.InNamespace(w.Namespace), client.MatchingLabels{ownerLabel: w.Name}); err != nil {
		return reconcile.Result{}, err
	}
	existing := make(map[string]bool, len(parts.Items))
	for i := range parts.Items {
		existing[parts.Items[i].Name] = true
	}
	desired := make(map[string]bool, w.Spec.Replicas)
	for i := int32(0); i < w.Spec.Replicas; i++ {
		name := fmt.Sprintf("%s-%d", w.Name, i)
		desired[name] = true
		if existing[name] {
			continue
		}
		p := &Part{
			ObjectMeta: metav1.ObjectMeta{
				Name: name, Namespace: w.Namespace,
				Labels: map[string]string{ownerLabel: w.Name},
			},
			Spec: PartSpec{Widget: w.Name},
		}
		if err := r.Create(ctx, p); err != nil && !apierrors.IsAlreadyExists(err) {
			return reconcile.Result{}, err
		}
	}
	for i := range parts.Items {
		p := &parts.Items[i]
		if desired[p.Name] {
			continue
		}
		if err := r.Delete(ctx, p); err != nil && !apierrors.IsNotFound(err) {
			return reconcile.Result{}, err
		}
	}
	// status.ready is the number of Parts this reconcile observed; Part events requeue the
	// Widget, so it converges after creates/deletes.
	ready := int32(len(parts.Items))
	if err := r.writeStatus(ctx, req.NamespacedName, ready); err != nil {
		return reconcile.Result{}, err
	}
	return reconcile.Result{}, nil
}

// finalize deletes the owned Parts with an uncached read (so a lagging informer cannot leave an
// orphan when the finalizer is removed), then removes the finalizer.
func (r *WidgetReconciler) finalize(ctx context.Context, key types.NamespacedName) (reconcile.Result, error) {
	var parts PartList
	if err := r.APIReader.List(ctx, &parts, client.InNamespace(key.Namespace), client.MatchingLabels{ownerLabel: key.Name}); err != nil {
		return reconcile.Result{}, err
	}
	for i := range parts.Items {
		if err := r.Delete(ctx, &parts.Items[i]); err != nil && !apierrors.IsNotFound(err) {
			return reconcile.Result{}, err
		}
	}
	if len(parts.Items) > 0 {
		return reconcile.Result{RequeueAfter: 20 * time.Millisecond}, nil
	}
	err := r.mutate(ctx, key, func(w *Widget) bool {
		if !contains(w.Finalizers, finalizer) {
			return false
		}
		w.Finalizers = remove(w.Finalizers, finalizer)
		return true
	})
	return reconcile.Result{}, err
}

func (r *WidgetReconciler) writeStatus(ctx context.Context, key types.NamespacedName, ready int32) error {
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		var w Widget
		if err := r.APIReader.Get(ctx, key, &w); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return err
		}
		if w.Status.Ready == ready {
			return nil
		}
		w.Status.Ready = ready
		if r.Probe.useSubresource() {
			if err := r.Status().Update(ctx, &w); err == nil {
				return nil
			} else {
				// Only a server without a status subresource makes this fail; record it and
				// fall through to the plain Update on the same object (Tenon did not mutate it).
				r.Probe.recordFailure(err)
			}
		}
		return r.Update(ctx, &w)
	})
}

// mutate applies fn to a fresh object and writes it. Retries on conflicts with a fresh read.
func (r *WidgetReconciler) mutate(ctx context.Context, key types.NamespacedName, fn func(*Widget) bool) error {
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		var w Widget
		if err := r.APIReader.Get(ctx, key, &w); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return err
		}
		if !fn(&w) {
			return nil
		}
		return r.Update(ctx, &w)
	})
}

func (p *statusProbe) useSubresource() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.probed && p.works
}

func (p *statusProbe) recordFailure(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.probed {
		p.probed, p.works, p.probeErr = true, false, err.Error()
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func remove(xs []string, x string) []string {
	out := xs[:0]
	for _, v := range xs {
		if v != x {
			out = append(out, v)
		}
	}
	return out
}

// partToWidget maps a Part event to its Widget through the owner label. controller-runtime's
// Owns relies on ownerReferences, which Tenon deliberately does not use for GC.
// Tenon watch DELETED events now carry the object's last state (like Kubernetes), labels
// included, so the label survives deletion and no name fallback is needed.
func partToWidget(_ context.Context, o client.Object) []reconcile.Request {
	name := o.GetLabels()[ownerLabel]
	if name == "" {
		return nil
	}
	return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: o.GetNamespace(), Name: name}}}
}

// ------------------------------------------------------------------ manager lifecycle

type managerRun struct {
	ID     string
	cancel context.CancelFunc
	done   chan error
	Count  *atomic.Int64
	Mgr    ctrl.Manager
	once   sync.Once
	err    error
}

func startManager(cfg *rest.Config, scheme *runtime.Scheme, id string, leaderElection bool, probe *statusProbe) (*managerRun, error) {
	// client-go v1.37's leader election typed clients default to
	// application/vnd.kubernetes.protobuf, which Tenon does not decode (415). The API speaks
	// JSON (and CBOR), so make the lease lock explicitly JSON.
	leaderCfg := rest.CopyConfig(cfg)
	leaderCfg.ContentType = "application/json"
	leaderCfg.AcceptContentTypes = "application/json"
	opts := ctrl.Options{
		Scheme:                        scheme,
		Metrics:                       metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress:        "0",
		LeaderElection:                leaderElection,
		LeaderElectionConfig:          leaderCfg,
		LeaderElectionID:              "tenon-ctrlrt-e2e",
		LeaderElectionNamespace:       namespace,
		LeaderElectionResourceLock:    "leases",
		LeaderElectionReleaseOnCancel: true,
		Cache: cache.Options{
			DefaultNamespaces: map[string]cache.Config{namespace: {}},
		},
	}
	mgr, err := ctrl.NewManager(cfg, opts)
	if err != nil {
		return nil, err
	}
	count := &atomic.Int64{}
	r := &WidgetReconciler{
		Client:    mgr.GetClient(),
		APIReader: mgr.GetAPIReader(),
		Probe:     probe,
		Count:     count,
	}
	err = ctrl.NewControllerManagedBy(mgr).
		Named("widget-"+id).
		For(&Widget{}).
		Watches(&Part{}, handler.EnqueueRequestsFromMapFunc(partToWidget)).
		Complete(r)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	run := &managerRun{ID: id, cancel: cancel, done: make(chan error, 1), Count: count, Mgr: mgr}
	go func() { run.done <- mgr.Start(ctx) }()
	return run, nil
}

// stop is idempotent: the scenario restarts managers explicitly and also defers a stop.
func (m *managerRun) stop() error {
	m.once.Do(func() {
		m.cancel()
		select {
		case m.err = <-m.done:
		case <-time.After(20 * time.Second):
			m.err = fmt.Errorf("manager %s did not stop", m.ID)
		}
	})
	return m.err
}

func waitElected(ctx context.Context, m *managerRun, d time.Duration) error {
	select {
	case <-m.Mgr.Elected():
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return fmt.Errorf("manager %s not elected after %s", m.ID, d)
	}
}

// ------------------------------------------------------------------ TRDs / direct client

func trd(fields map[string]string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "tenon.io/v1",
		"kind":       "TenonResourceDefinition",
		"metadata":   map[string]any{"name": fields["name"]},
		"spec": map[string]any{
			"group": fields["group"],
			"scope": "Namespaced",
			"names": map[string]any{
				"plural": fields["plural"], "singular": fields["singular"],
				"kind": fields["kind"], "listKind": fields["listKind"],
			},
			"versions": []any{map[string]any{"name": "v1", "served": true, "storage": true}},
		},
	}}
	u.SetGroupVersionKind(schema.GroupVersionKind{Group: "tenon.io", Version: "v1", Kind: "TenonResourceDefinition"})
	return u
}

func setup(ctx context.Context, c client.Client) error {
	ns := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "tenon.io/v1", "kind": "TenonNamespace", "metadata": map[string]any{"name": namespace},
	}}
	ns.SetGroupVersionKind(schema.GroupVersionKind{Group: "tenon.io", Version: "v1", Kind: "TenonNamespace"})
	if err := c.Create(ctx, ns); err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create TenonNamespace: %w", err)
	}
	trds := []*unstructured.Unstructured{
		trd(map[string]string{"name": "widgets.demo.tenon.io", "group": demoGroup, "plural": "widgets", "singular": "widget", "kind": "Widget", "listKind": "WidgetList"}),
		trd(map[string]string{"name": "parts.demo.tenon.io", "group": demoGroup, "plural": "parts", "singular": "part", "kind": "Part", "listKind": "PartList"}),
		trd(map[string]string{"name": "leases.coordination.k8s.io", "group": "coordination.k8s.io", "plural": "leases", "singular": "lease", "kind": "Lease", "listKind": "LeaseList"}),
	}
	for _, t := range trds {
		if err := c.Create(ctx, t); err != nil && !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("create TRD %v: %w", t.Object["metadata"], err)
		}
	}
	return nil
}

// probeStatus documents what controller-runtime's Status.Update does against Tenon.
func probeStatus(ctx context.Context, c client.Client, probe *statusProbe) (bool, string, error) {
	w := &Widget{ObjectMeta: metav1.ObjectMeta{Name: "status-probe", Namespace: namespace}, Spec: WidgetSpec{Replicas: 0}}
	if err := c.Create(ctx, w); err != nil {
		return false, "", err
	}
	defer func() { _ = c.Delete(ctx, w) }()
	var got Widget
	if err := c.Get(ctx, client.ObjectKeyFromObject(w), &got); err != nil {
		return false, "", err
	}
	got.Status.Ready = 7
	subErr := c.Status().Update(ctx, &got)
	var after Widget
	if err := c.Get(ctx, client.ObjectKeyFromObject(w), &after); err != nil {
		return false, "", err
	}
	subPersisted := after.Status.Ready == 7
	if subErr != nil {
		// The plain client must work on the same object (resourceVersion unchanged by the
		// failed PUT).
		if err := c.Get(ctx, client.ObjectKeyFromObject(w), &got); err != nil {
			return false, subErr.Error(), err
		}
		got.Status.Ready = 9
		if err := c.Update(ctx, &got); err != nil {
			return false, subErr.Error(), fmt.Errorf("plain status update also failed: %w", err)
		}
		if err := c.Get(ctx, client.ObjectKeyFromObject(w), &after); err != nil {
			return false, subErr.Error(), err
		}
		if after.Status.Ready != 9 {
			return false, subErr.Error(), fmt.Errorf("plain Update did not persist status.ready (got %d)", after.Status.Ready)
		}
	}
	works := subErr == nil && subPersisted
	probe.mu.Lock()
	probe.probed, probe.works = true, works
	probe.mu.Unlock()
	return works, fmt.Sprintf("%v", subErr), nil
}

// ------------------------------------------------------------------ checks

type checker struct {
	failed int
}

func (c *checker) check(name string, fn func() error) {
	start := time.Now()
	if err := fn(); err != nil {
		c.failed++
		fmt.Printf("FAIL %s (%s): %v\n", name, time.Since(start).Round(time.Millisecond), err)
		return
	}
	fmt.Printf("PASS %s (%s)\n", name, time.Since(start).Round(time.Millisecond))
}

func waitFor(what string, d time.Duration, fn func() (bool, string)) error {
	deadline := time.Now().Add(d)
	var last string
	for {
		ok, msg := fn()
		if ok {
			return nil
		}
		last = msg
		if time.Now().After(deadline) {
			return fmt.Errorf("%s: timeout after %s: %s", what, d, last)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// observe reads widgets and parts directly (not through the cache) and compares them with want.
func observe(ctx context.Context, c client.Client, want map[string]int32) (bool, string) {
	var ws WidgetList
	if err := c.List(ctx, &ws, client.InNamespace(namespace)); err != nil {
		return false, fmt.Sprintf("list widgets: %v", err)
	}
	var ps PartList
	if err := c.List(ctx, &ps, client.InNamespace(namespace)); err != nil {
		return false, fmt.Sprintf("list parts: %v", err)
	}
	live := map[string]bool{}
	for _, w := range ws.Items {
		if w.DeletionTimestamp.IsZero() {
			live[w.Name] = true
		}
	}
	byOwner := map[string]int{}
	orphans := []string{}
	for _, p := range ps.Items {
		owner := p.Labels[ownerLabel]
		if !live[owner] {
			orphans = append(orphans, p.Name)
		}
		byOwner[owner]++
	}
	var problems []string
	if len(orphans) > 0 {
		problems = append(problems, "orphan parts: "+strings.Join(orphans, ","))
	}
	for name, replicas := range want {
		var found *Widget
		for i := range ws.Items {
			if ws.Items[i].Name == name {
				found = &ws.Items[i]
				break
			}
		}
		if found == nil {
			problems = append(problems, name+": widget missing")
			continue
		}
		if !contains(found.Finalizers, finalizer) {
			problems = append(problems, name+": missing finalizer")
		}
		if found.Spec.Replicas != replicas {
			problems = append(problems, fmt.Sprintf("%s: spec.replicas=%d want %d", name, found.Spec.Replicas, replicas))
		}
		if got := byOwner[name]; got != int(replicas) {
			problems = append(problems, fmt.Sprintf("%s: %d parts want %d", name, got, replicas))
		}
		if found.Status.Ready != replicas {
			problems = append(problems, fmt.Sprintf("%s: status.ready=%d want %d", name, found.Status.Ready, replicas))
		}
	}
	if len(problems) > 0 {
		return false, strings.Join(problems, "; ")
	}
	return true, ""
}

func createWidgets(ctx context.Context, c client.Client, replicas map[string]int32) error {
	for name, n := range replicas {
		w := &Widget{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}, Spec: WidgetSpec{Replicas: n}}
		if err := c.Create(ctx, w); err != nil {
			return fmt.Errorf("create %s: %w", name, err)
		}
	}
	return nil
}

func setReplicas(ctx context.Context, c client.Client, updates map[string]int32) error {
	for name, replicas := range updates {
		err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
			var w Widget
			if err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &w); err != nil {
				return err
			}
			if w.Spec.Replicas == replicas {
				return nil
			}
			w.Spec.Replicas = replicas
			return c.Update(ctx, &w)
		})
		if err != nil {
			return fmt.Errorf("scale %s: %w", name, err)
		}
	}
	return nil
}

func deleteWidgets(ctx context.Context, c client.Client, names []string) error {
	for _, name := range names {
		err := c.Delete(ctx, &Widget{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}})
		if err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("delete %s: %w", name, err)
		}
	}
	return nil
}

func leaseHolder(ctx context.Context, cfg *rest.Config) (string, error) {
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return "", err
	}
	l, err := cs.CoordinationV1().Leases(namespace).Get(ctx, "tenon-ctrlrt-e2e", metav1.GetOptions{})
	if err != nil {
		return "", err
	}
	if l.Spec.HolderIdentity == nil {
		return "", nil
	}
	return *l.Spec.HolderIdentity, nil
}

func main() {
	flag.Parse()
	if *kubeconfig == "" {
		fmt.Fprintln(os.Stderr, "-kubeconfig is required")
		os.Exit(2)
	}
	if *restartCmd == "" {
		fmt.Fprintln(os.Stderr, "-restart-cmd is required")
		os.Exit(2)
	}
	if *debug {
		log.SetLogger(zap.New(zap.UseDevMode(true), zap.WriteTo(os.Stderr)))
	} else {
		log.SetLogger(logr.Discard())
	}
	cfg, err := clientcmd.BuildConfigFromFlags("", *kubeconfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kubeconfig: %v\n", err)
		os.Exit(2)
	}
	cfg.QPS, cfg.Burst = 200, 400
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	scheme := newScheme()
	// A fresh client after the TRDs exist: a REST mapper that discovered /apis before the TRDs
	// would otherwise be a stale snapshot for the manager (setup only needs the builtin types).
	setupClient, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		fmt.Fprintf(os.Stderr, "client: %v\n", err)
		os.Exit(2)
	}
	h := &checker{}
	if err := setup(ctx, setupClient); err != nil {
		fmt.Fprintf(os.Stderr, "setup: %v\n", err)
		os.Exit(1)
	}
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		fmt.Fprintf(os.Stderr, "client: %v\n", err)
		os.Exit(2)
	}
	fmt.Printf("TRDs created: widgets/parts in %s/v1, leases.coordination.k8s.io/v1\n", demoGroup)

	probe := &statusProbe{}
	works, probeErr, err := probeStatus(ctx, c, probe)
	if err != nil {
		fmt.Fprintf(os.Stderr, "status probe: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("STATUS: Status().Update works=%v err=%q (plain Update used when false)\n", works, probeErr)

	rng := rand.New(rand.NewSource(*seed))
	want := map[string]int32{}
	names := make([]string, 20)
	for i := range names {
		names[i] = fmt.Sprintf("w%02d", i)
		want[names[i]] = int32(rng.Intn(6)) // 0..5 replicas
	}

	m1, err := startManager(cfg, scheme, "m1", true, probe)
	if err != nil {
		fmt.Fprintf(os.Stderr, "start manager: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = m1.stop() }()

	h.check("leader election acquires the coordination.k8s.io Lease", func() error {
		if err := waitElected(ctx, m1, 15*time.Second); err != nil {
			return err
		}
		holder, err := leaseHolder(ctx, cfg)
		if err != nil {
			return fmt.Errorf("get Lease: %w", err)
		}
		fmt.Printf("  lease holder: %q\n", holder)
		if holder == "" {
			return fmt.Errorf("lease has empty holderIdentity")
		}
		return nil
	})

	h.check("create 20 widgets with random replicas; Parts and status converge", func() error {
		if err := createWidgets(ctx, c, want); err != nil {
			return err
		}
		return waitFor("initial convergence", 40*time.Second, func() (bool, string) {
			return observe(ctx, c, want)
		})
	})

	h.check("scale up and down; Parts and status converge", func() error {
		updates := map[string]int32{}
		for i := 0; i < 10; i++ {
			updates[names[i]] = int32(rng.Intn(8)) // 0..7
		}
		for k, v := range updates {
			want[k] = v
		}
		if err := setReplicas(ctx, c, updates); err != nil {
			return err
		}
		return waitFor("scale convergence", 40*time.Second, func() (bool, string) {
			return observe(ctx, c, want)
		})
	})

	h.check("delete 5 widgets through the finalizer; no orphaned Parts", func() error {
		doomed := names[:5]
		if err := deleteWidgets(ctx, c, doomed); err != nil {
			return err
		}
		for _, n := range doomed {
			delete(want, n)
		}
		return waitFor("finalizer cleanup", 40*time.Second, func() (bool, string) {
			return observe(ctx, c, want)
		})
	})

	h.check("tenon restart: manager watch/informers recover and keep reconciling", func() error {
		out, err := exec.CommandContext(ctx, "bash", "-c", *restartCmd).CombinedOutput()
		if err != nil {
			return fmt.Errorf("restart command: %w: %s", err, out)
		}
		// Exercise the restarted server: create, scale and delete while the manager is live.
		fresh := []string{"post-restart-a", "post-restart-b"}
		for _, n := range fresh {
			want[n] = int32(1 + rng.Intn(4))
		}
		if err := createWidgets(ctx, c, map[string]int32{fresh[0]: want[fresh[0]], fresh[1]: want[fresh[1]]}); err != nil {
			return err
		}
		if err := setReplicas(ctx, c, map[string]int32{names[5]: 9}); err != nil {
			return err
		}
		want[names[5]] = 9
		if err := deleteWidgets(ctx, c, []string{fresh[1]}); err != nil {
			return err
		}
		delete(want, fresh[1])
		return waitFor("post-tenon-restart convergence", 45*time.Second, func() (bool, string) {
			return observe(ctx, c, want)
		})
	})

	h.check("manager restart: fresh cache relists and converges", func() error {
		if err := m1.stop(); err != nil {
			return fmt.Errorf("stop manager: %w", err)
		}
		// Change state while no manager runs; the restarted manager must observe it on relist.
		if err := setReplicas(ctx, c, map[string]int32{names[6]: 2, names[7]: 6}); err != nil {
			return err
		}
		want[names[6]], want[names[7]] = 2, 6
		m2, err := startManager(cfg, scheme, "m2", false, probe)
		if err != nil {
			return err
		}
		defer func() { _ = m2.stop() }()
		if err := waitFor("manager2 reconciles", 20*time.Second, func() (bool, string) {
			if m2.Count.Load() == 0 {
				return false, "no reconciles yet"
			}
			return true, ""
		}); err != nil {
			return err
		}
		return waitFor("post-manager-restart convergence", 40*time.Second, func() (bool, string) {
			return observe(ctx, c, want)
		})
	})

	h.check("two managers with leader election: exactly one reconciles", func() error {
		a, err := startManager(cfg, scheme, "leader-a", true, probe)
		if err != nil {
			return err
		}
		defer func() { _ = a.stop() }()
		if err := waitElected(ctx, a, 20*time.Second); err != nil {
			return err
		}
		b, err := startManager(cfg, scheme, "leader-b", true, probe)
		if err != nil {
			return err
		}
		defer func() { _ = b.stop() }()
		// Give the second candidate time to try (and fail) to acquire the lease.
		time.Sleep(5 * time.Second)
		// Touch a widget so the leader has work.
		if err := setReplicas(ctx, c, map[string]int32{names[8]: 4}); err != nil {
			return err
		}
		want[names[8]] = 4
		if err := waitFor("leader reconciles touched widget", 30*time.Second, func() (bool, string) {
			return observe(ctx, c, want)
		}); err != nil {
			return err
		}
		ac, bc := a.Count.Load(), b.Count.Load()
		holder, _ := leaseHolder(ctx, cfg)
		fmt.Printf("  lease holder: %q, reconciles leader-a=%d leader-b=%d\n", holder, ac, bc)
		if (ac > 0) == (bc > 0) {
			return fmt.Errorf("expected exactly one reconciling manager, got a=%d b=%d", ac, bc)
		}
		return nil
	})

	h.check("final state is fully converged and has no orphans", func() error {
		var ws WidgetList
		if err := c.List(ctx, &ws, client.InNamespace(namespace)); err != nil {
			return err
		}
		if len(ws.Items) != len(want) {
			return fmt.Errorf("widget count %d want %d", len(ws.Items), len(want))
		}
		return waitFor("final convergence", 30*time.Second, func() (bool, string) {
			return observe(ctx, c, want)
		})
	})

	if h.failed > 0 {
		fmt.Printf("%d check(s) FAILED\n", h.failed)
		os.Exit(1)
	}
	fmt.Println("controller-runtime e2e: PASSED")
}
