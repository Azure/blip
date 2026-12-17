package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type objectMeta struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace"`
	ResourceVersion   string            `json:"resourceVersion"`
	Labels            map[string]string `json:"labels"`
	Finalizers        []string          `json:"finalizers,omitempty"`
	DeletionTimestamp string            `json:"deletionTimestamp,omitempty"`
}
type objectSpec struct {
	N int64 `json:"n"`
}
type object struct {
	APIVersion string     `json:"apiVersion"`
	Kind       string     `json:"kind"`
	Metadata   objectMeta `json:"metadata"`
	Spec       objectSpec `json:"spec"`
}
type listObj struct {
	Metadata struct {
		ResourceVersion string `json:"resourceVersion"`
	} `json:"metadata"`
	Items []object `json:"items"`
}
type statusObj struct {
	Code    int    `json:"code"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

type client struct {
	base     string
	bases    []string // all node API URLs; base is bases[0] for setup / final LIST
	ns       string
	hc       *http.Client
	streamHC *http.Client
	tlsCfg   *tls.Config
}

func newClient(base, ns, ca, cert, key string) (*client, error) {
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(ca)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no certificates in %s", ca)
	}
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{pair}, RootCAs: pool, MinVersion: tls.VersionTLS12}
	bases := strings.Split(base, ",")
	tr := &http.Transport{TLSClientConfig: tlsCfg, MaxIdleConnsPerHost: 64, IdleConnTimeout: 30 * time.Second}
	return &client{
		base:     bases[0],
		bases:    bases,
		ns:       ns,
		hc:       &http.Client{Transport: tr, Timeout: 15 * time.Second},
		streamHC: &http.Client{Transport: tr},
		tlsCfg:   tlsCfg,
	}, nil
}

// withBase returns a client bound to another node's API port, so workload clients can be spread
// across the cluster while every operation still uses its own connection pool.
func (c *client) withBase(base string) *client {
	tr := c.hc.Transport.(*http.Transport).Clone()
	return &client{
		base:     base,
		bases:    c.bases,
		ns:       c.ns,
		hc:       &http.Client{Transport: tr, Timeout: 15 * time.Second},
		streamHC: &http.Client{Transport: tr},
		tlsCfg:   c.tlsCfg,
	}
}

func (c *client) request(ctx context.Context, method, path, ctype string, body []byte) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, r)
	if err != nil {
		return 0, nil, err
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, b, err
}

func parseRV(s string) (uint64, error) { return strconv.ParseUint(s, 10, 64) }

func statusCode(body []byte) int {
	var s statusObj
	if json.Unmarshal(body, &s) == nil {
		return s.Code
	}
	return 0
}

// classify maps an HTTP result to an outcome. 429 is a definite failure: the API acquires the
// inflight permit before dispatching, so the op never reached the store. 5xx and transport errors
// are indeterminate (the request may have been applied).
func classify(code int, err error) Outcome {
	if err != nil {
		return OutInfo
	}
	switch {
	case code >= 200 && code < 300:
		return OutOk
	case code == 429:
		return OutFail
	case code >= 500:
		return OutInfo
	default:
		return OutFail
	}
}

func (c *client) listObjects(ctx context.Context, ns, labelVal string) (map[string]struct {
	Value int64
	RV    uint64
}, uint64, error) {
	path := fmt.Sprintf("/apis/demo.tenon.io/v1/namespaces/%s/widgets", ns)
	if labelVal != "" {
		path += "?labelSelector=grp%3D" + labelVal
	}
	code, body, err := c.request(ctx, http.MethodGet, path, "", nil)
	if err != nil {
		return nil, 0, err
	}
	if code != 200 {
		return nil, 0, fmt.Errorf("list HTTP %d: %s", code, trimBody(body))
	}
	var l listObj
	if err := json.Unmarshal(body, &l); err != nil {
		return nil, 0, err
	}
	rv, _ := parseRV(l.Metadata.ResourceVersion)
	out := map[string]struct {
		Value int64
		RV    uint64
	}{}
	for _, o := range l.Items {
		orv, _ := parseRV(o.Metadata.ResourceVersion)
		out[o.Metadata.Name] = struct {
			Value int64
			RV    uint64
		}{Value: o.Spec.N, RV: orv}
	}
	return out, rv, nil
}

func (c *client) health(ctx context.Context) bool {
	code, _, err := c.request(ctx, http.MethodGet, "/healthz", "", nil)
	return err == nil && code == 200
}

// ---------------------------------------------------------------- setup

func (c *client) createKind(ctx context.Context, path string, obj any) (int, []byte, error) {
	b, _ := json.Marshal(obj)
	return c.request(ctx, http.MethodPost, path, "application/json", b)
}

func (c *client) setup(ctx context.Context) error {
	ns := map[string]any{
		"apiVersion": "tenon.io/v1", "kind": "TenonNamespace",
		"metadata": map[string]any{"name": c.ns},
	}
	trd := map[string]any{
		"apiVersion": "tenon.io/v1", "kind": "TenonResourceDefinition",
		"metadata": map[string]any{"name": "widgets.demo.tenon.io"},
		"spec": map[string]any{
			"group": "demo.tenon.io", "scope": "Namespaced",
			"names":    map[string]any{"plural": "widgets", "singular": "widget", "kind": "Widget", "listKind": "WidgetList"},
			"versions": []any{map[string]any{"name": "v1", "served": true, "storage": true}},
		},
	}
	// The node may still be starting (or a nemesis run may still be in flight): retry until the
	// custom resource is servable.
	deadline := time.Now().Add(60 * time.Second)
	for {
		code, body, err := c.createKind(ctx, "/apis/tenon.io/v1/tenonnamespaces", ns)
		if err == nil && (code == 201 || code == 200 || code == 409) {
			code, body, err = c.createKind(ctx, "/apis/tenon.io/v1/tenonresourcedefinitions", trd)
			if err == nil && (code == 201 || code == 200 || code == 409) {
				if _, _, err := c.listObjects(ctx, c.ns, ""); err == nil {
					return nil
				}
			}
		}
		if time.Now().After(deadline) {
			if err != nil {
				return fmt.Errorf("setup: %w", err)
			}
			return fmt.Errorf("setup: last HTTP %d: %s", code, trimBody(body))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// ---------------------------------------------------------------- workload

type runner struct {
	c        *client
	h        *History
	mu       *sync.Mutex
	keys     []string
	ns       string
	stopFile string
	seed     int64
}

// finalizer holds the objects of finalizer keys (History.Fin): a delete only sets
// deletionTimestamp, and the update that drops the finalizer completes it.
const finalizer = "jepsen.tenon.io/hold"

func (r *runner) record(o Op) {
	r.mu.Lock()
	r.h.Ops = append(r.h.Ops, o)
	r.mu.Unlock()
}

func widgetBody(ns, key, label string, val int64, fin bool) map[string]any {
	meta := map[string]any{
		"name": key, "namespace": ns,
		"labels": map[string]any{"grp": label, "jkey": key},
	}
	if fin {
		meta["finalizers"] = []string{finalizer}
	}
	return map[string]any{
		"apiVersion": "demo.tenon.io/v1", "kind": "Widget",
		"metadata": meta,
		"spec":     map[string]any{"n": val},
	}
}

func (r *runner) keyPath(key string) string {
	return fmt.Sprintf("/apis/demo.tenon.io/v1/namespaces/%s/widgets/%s", r.ns, key)
}

func (r *runner) labelFor(key string) string {
	if r.h.KeyLabels[key] == "a" {
		return "a"
	}
	return "b"
}

func (r *runner) get(ctx context.Context, clientID int, key string) (Op, *object, bool) {
	call := nowNanos()
	code, body, err := r.c.request(ctx, http.MethodGet, r.keyPath(key), "", nil)
	ret := nowNanos()
	op := Op{Client: clientID, Key: key, Kind: KindGet, Call: call, RealReturn: ret}
	if err != nil {
		op.Out, op.Code = OutInfo, 0
		r.record(op)
		return op, nil, false
	}
	op.Out = classify(code, nil)
	op.Code = code
	if op.Out == OutOk {
		var o object
		if json.Unmarshal(body, &o) != nil {
			op.Out = OutInfo
			r.record(op)
			return op, nil, false
		}
		op.OutVal = o.Spec.N
		op.OutRV, _ = parseRV(o.Metadata.ResourceVersion)
		op.OutFin, op.OutDel = len(o.Metadata.Finalizers) > 0, o.Metadata.DeletionTimestamp != ""
		r.record(op)
		return op, &o, true
	}
	if code >= 400 && code < 500 {
		op.Code = statusCode(body)
		if op.Code == 0 {
			op.Code = code
		}
	}
	r.record(op)
	return op, nil, false
}

func (r *runner) create(ctx context.Context, clientID int, key string, val int64) {
	call := nowNanos()
	fin := r.h.Fin[key]
	b, _ := json.Marshal(widgetBody(r.ns, key, r.labelFor(key), val, fin))
	code, body, err := r.c.request(ctx, http.MethodPost,
		fmt.Sprintf("/apis/demo.tenon.io/v1/namespaces/%s/widgets", r.ns), "application/json", b)
	ret := nowNanos()
	op := Op{Client: clientID, Key: key, Kind: KindCreate, Call: call, RealReturn: ret, InVal: val, InFin: fin}
	r.finishWrite(&op, code, body, err, val)
}

func (r *runner) finishWrite(op *Op, code int, body []byte, err error, newVal int64) {
	op.Out = classify(code, err)
	op.Code = code
	if op.Out == OutOk {
		var o object
		if json.Unmarshal(body, &o) == nil {
			op.OutVal = o.Spec.N
			op.OutRV, _ = parseRV(o.Metadata.ResourceVersion)
			op.OutFin, op.OutDel = len(o.Metadata.Finalizers) > 0, o.Metadata.DeletionTimestamp != ""
		}
	} else if code >= 400 && code < 500 {
		if c := statusCode(body); c != 0 {
			op.Code = c
		}
	}
	if op.Out == OutOk && op.OutVal == 0 && newVal != 0 {
		op.OutVal = newVal
	}
	r.record(*op)
}

func (r *runner) update(ctx context.Context, clientID int, key string, newVal int64) {
	call := nowNanos()
	_, obj, ok := r.get(ctx, clientID, key)
	if !ok || obj == nil {
		return // no PUT was sent: the internal GET already recorded its own outcome
	}
	// A finalizer key sets or drops the finalizer at random; dropping it from a deleting object
	// completes the delete.
	fin := len(obj.Metadata.Finalizers) > 0
	if r.h.Fin[key] {
		fin = rand.Intn(2) == 0
		obj.Metadata.Finalizers = nil
		if fin {
			obj.Metadata.Finalizers = []string{finalizer}
		}
	}
	// Rebuild the full object from the GET response to keep uid/creationTimestamp/labels.
	body, _ := json.Marshal(obj)
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return
	}
	m["spec"] = map[string]any{"n": newVal}
	b, _ := json.Marshal(m)
	rv, _ := parseRV(obj.Metadata.ResourceVersion)
	code, resp, err := r.c.request(ctx, http.MethodPut, r.keyPath(key), "application/json", b)
	ret := nowNanos()
	op := Op{Client: clientID, Key: key, Kind: KindUpdate, Call: call, RealReturn: ret,
		InNew: newVal, InRV: rv, HasRV: true, InFin: fin}
	r.finishWrite(&op, code, resp, err, newVal)
}

func (r *runner) patch(ctx context.Context, clientID int, key string, newVal int64) {
	call := nowNanos()
	_, obj, ok := r.get(ctx, clientID, key)
	if !ok || obj == nil {
		return
	}
	rv := obj.Metadata.ResourceVersion
	patch := []map[string]any{
		{"op": "test", "path": "/metadata/resourceVersion", "value": rv},
		{"op": "test", "path": "/spec/n", "value": obj.Spec.N},
		{"op": "replace", "path": "/spec/n", "value": newVal},
	}
	b, _ := json.Marshal(patch)
	code, resp, err := r.c.request(ctx, http.MethodPatch, r.keyPath(key), "application/json-patch+json", b)
	ret := nowNanos()
	rvn, _ := parseRV(rv)
	op := Op{Client: clientID, Key: key, Kind: KindPatch, Call: call, RealReturn: ret,
		InVal: obj.Spec.N, InNew: newVal, InRV: rvn, HasRV: true}
	r.finishWrite(&op, code, resp, err, newVal)
}

func (r *runner) delete(ctx context.Context, clientID int, key string) {
	call := nowNanos()
	// Half CAS with a resourceVersion precondition, half unconditional. Finalizer keys always
	// use CAS from a GET without deletionTimestamp: deleting a deleting object is a no-op that
	// returns its old rv, which the ack index would take for a new write.
	if r.h.Fin[key] || rand.Intn(2) == 0 {
		_, obj, ok := r.get(ctx, clientID, key)
		if !ok || obj == nil || obj.Metadata.DeletionTimestamp != "" {
			return
		}
		b, _ := json.Marshal(map[string]any{"preconditions": map[string]any{"resourceVersion": obj.Metadata.ResourceVersion}})
		rv, _ := parseRV(obj.Metadata.ResourceVersion)
		code, resp, err := r.c.request(ctx, http.MethodDelete, r.keyPath(key), "application/json", b)
		ret := nowNanos()
		op := Op{Client: clientID, Key: key, Kind: KindDelete, Call: call, RealReturn: ret, InRV: rv, HasRV: true}
		r.finishWrite(&op, code, resp, err, 0)
		return
	}
	code, resp, err := r.c.request(ctx, http.MethodDelete, r.keyPath(key), "application/json", []byte("{}"))
	ret := nowNanos()
	op := Op{Client: clientID, Key: key, Kind: KindDelete, Call: call, RealReturn: ret}
	r.finishWrite(&op, code, resp, err, 0)
}

func (r *runner) runClient(ctx context.Context, clientID int, until time.Time) int {
	rng := rand.New(rand.NewSource(r.seed*1000 + int64(clientID)))
	ops := 0
	for time.Now().Before(until) && ctx.Err() == nil {
		key := r.keys[rng.Intn(len(r.keys))]
		val := int64(clientID)*1_000_000 + int64(ops+1)
		switch n := rng.Intn(100); {
		case n < 18:
			r.create(ctx, clientID, key, val)
		case n < 55:
			r.get(ctx, clientID, key)
		case n < 75:
			r.update(ctx, clientID, key, val)
		case n < 90:
			r.patch(ctx, clientID, key, val)
		default:
			r.delete(ctx, clientID, key)
		}
		ops++
		// Indeterminate ops already cost a timeout; otherwise keep the rate moderate enough that
		// porcupine and the watch checker stay fast after the run.
		if rng.Intn(2) == 0 {
			select {
			case <-ctx.Done():
			case <-time.After(time.Duration(5+rng.Intn(25)) * time.Millisecond):
			}
		}
	}
	return ops
}
