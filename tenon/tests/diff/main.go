// Differential conformance harness: replays one fixed script of raw HTTP requests and records
// normalized responses, so a real kube-apiserver (CRD) and Tenon (TRD) can be compared.
//
//	diff record --base https://host:port --cert c --key k --ca ca --out kube.json
//	diff compare kube.json tenon.json
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

const base = "/apis/demo.tenon.io/v1"

type result map[string]any

var client *http.Client
var out = result{}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "record":
		record(os.Args[2:])
	case "compare":
		compare(os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: diff record --base URL --cert C --key K --ca CA --out FILE | diff compare A.json B.json")
	os.Exit(2)
}

func record(args []string) {
	fs := flag.NewFlagSet("record", flag.ExitOnError)
	url := fs.String("base", "", "server base URL")
	cert := fs.String("cert", "", "client cert")
	key := fs.String("key", "", "client key")
	ca := fs.String("ca", "", "CA bundle")
	dst := fs.String("out", "", "output file")
	fs.Parse(args)
	pool := x509.NewCertPool()
	pem, err := os.ReadFile(*ca)
	must(err)
	pool.AppendCertsFromPEM(pem)
	pair, err := tls.LoadX509KeyPair(*cert, *key)
	must(err)
	client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12,
	}}}
	run(*url)
	b, err := json.MarshalIndent(out, "", "  ")
	must(err)
	must(os.WriteFile(*dst, append(b, '\n'), 0o644))
	fmt.Printf("recorded %d cases -> %s\n", len(out), *dst)
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// ---------------------------------------------------------------- HTTP

func do(method, path string, body any, ctype ...string) (int, any) {
	ct := ""
	if len(ctype) > 0 {
		ct = ctype[0]
	}
	return doCtx(context.Background(), method, path, body, ct)
}

func doCtx(ctx context.Context, method, path string, body any, ctype string) (int, any) {
	var r io.Reader
	if body != nil {
		switch b := body.(type) {
		case string:
			r = strings.NewReader(b)
		default:
			j, err := json.Marshal(b)
			must(err)
			r = bytes.NewReader(j)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(baseURL, "/")+path, r)
	must(err)
	if body != nil {
		if ctype == "" {
			ctype = "application/json"
		}
		req.Header.Set("Content-Type", ctype)
	}
	req.Header.Set("Accept", accept)
	if accept == "" {
		req.Header.Set("Accept", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, map[string]any{"error": err.Error()}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, map[string]any{"error": err.Error()}
	}
	var v any
	if len(data) == 0 {
		v = nil
	} else if err := json.Unmarshal(data, &v); err != nil {
		v = map[string]any{"raw": string(data)}
	}
	return resp.StatusCode, v
}

var baseURL string

// accept overrides the Accept header for the next request (empty = application/json).
var accept string

// ---------------------------------------------------------------- normalization

func normalize(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := map[string]any{}
		for k, val := range x {
			switch k {
			case "uid", "resourceVersion", "continue":
				if val != nil {
					m[k] = "<" + k + ">"
				}
			case "creationTimestamp", "deletionTimestamp":
				m[k] = "<ts>"
			case "name":
				if n, ok := val.(string); ok && strings.HasPrefix(n, "gen-") {
					m[k] = "<generated>"
				} else {
					m[k] = val
				}
			case "managedFields", "selfLink":
				// kube-only
			case "labels":
				// Tenon-only: every TRD object carries its shard.
				if l, ok := val.(map[string]any); ok {
					l = normalize(l).(map[string]any)
					delete(l, "tenon.io/shard")
					if len(l) > 0 {
						m[k] = l
					}
				} else {
					m[k] = normalize(val)
				}
			default:
				m[k] = normalize(val)
			}
		}
		return m
	case []any:
		a := make([]any, len(x))
		for i := range x {
			a[i] = normalize(x[i])
		}
		return a
	}
	return v
}

func shape(status int, body any) map[string]any {
	s := map[string]any{"status": status}
	m, ok := body.(map[string]any)
	if !ok {
		if body != nil {
			s["body"] = normalize(body)
		}
		return s
	}
	if m["kind"] == "Status" {
		s["reason"] = m["reason"]
		s["code"] = m["code"]
		if d, ok := m["details"].(map[string]any); ok {
			ds := map[string]any{}
			if causes, ok := d["causes"].([]any); ok {
				var cs []any
				for _, c := range causes {
					cm, _ := c.(map[string]any)
					cs = append(cs, map[string]any{"field": cm["field"], "reason": cm["reason"]})
				}
				ds["causes"] = cs
			}
			if len(ds) > 0 {
				s["details"] = ds
			}
		}
		return s
	}
	// kube emits an empty continue token and remainingItemCount; Tenon omits them when not paging.
	if md, ok := m["metadata"].(map[string]any); ok {
		if c, ok := md["continue"].(string); ok && c == "" {
			delete(md, "continue")
		}
		delete(md, "remainingItemCount")
	}
	if rs, ok := m["resources"].([]any); ok {
		for _, r := range rs {
			rm, _ := r.(map[string]any)
			delete(rm, "storageVersionHash")
			if verbs, ok := rm["verbs"].([]any); ok {
				sort.SliceStable(verbs, func(i, j int) bool {
					a, _ := verbs[i].(string)
					b, _ := verbs[j].(string)
					return a < b
				})
			}
		}
		sort.SliceStable(rs, func(i, j int) bool {
			a, _ := rs[i].(map[string]any)["name"].(string)
			b, _ := rs[j].(map[string]any)["name"].(string)
			return a < b
		})
	}
	// Lists: object order is not part of the API contract.
	if items, ok := m["items"].([]any); ok {
		sort.SliceStable(items, func(i, j int) bool {
			return itemName(items[i]) < itemName(items[j])
		})
	}
	s["kind"] = m["kind"]
	s["body"] = normalize(m)
	return s
}

func itemName(v any) string {
	m, _ := v.(map[string]any)
	md, _ := m["metadata"].(map[string]any)
	n, _ := md["name"].(string)
	return n
}

func rvOf(body any) string {
	m, _ := body.(map[string]any)
	md, _ := m["metadata"].(map[string]any)
	n, _ := md["resourceVersion"].(string)
	return n
}

func nameOf(body any) string { return itemName(body) }

func genOf(body any) any {
	m, _ := body.(map[string]any)
	md, _ := m["metadata"].(map[string]any)
	return md["generation"]
}

// ---------------------------------------------------------------- cases

func rec(name string, status int, body any, extra ...map[string]any) {
	s := shape(status, body)
	for _, e := range extra {
		for k, v := range e {
			s[k] = v
		}
	}
	out[name] = s
}

func obj(version, kind, name, ns string, spec map[string]any) map[string]any {
	md := map[string]any{"name": name}
	if ns != "" {
		md["namespace"] = ns
	}
	return map[string]any{"apiVersion": version, "kind": kind, "metadata": md, "spec": spec}
}

func run(url string) {
	baseURL = url
	api := "demo.tenon.io/v1"
	nsPath := base + "/namespaces/demo/widgets"

	// ---- create
	st, b := do("POST", nsPath, obj(api, "Widget", "w1", "demo", map[string]any{"size": 1}), "")
	rec("create/minimal", st, b)
	rvW1 := rvOf(b)

	st, b = do("POST", nsPath, obj(api, "Widget", "wdefault", "demo", map[string]any{"size": 2}), "")
	rec("create/defaults_applied", st, b)

	st, b = do("POST", nsPath, map[string]any{
		"apiVersion": api, "kind": "Widget",
		"metadata": map[string]any{"generateName": "gen-", "namespace": "demo"},
		"spec":     map[string]any{"size": 1},
	}, "")
	generated := strings.HasPrefix(nameOf(b), "gen-")
	rec("create/generate_name", st, b, map[string]any{"generated_prefix": generated})

	st, b = do("POST", nsPath, map[string]any{
		"apiVersion": api, "kind": "Widget", "metadata": map[string]any{"namespace": "demo"},
		"spec": map[string]any{"size": 1},
	}, "")
	rec("create/missing_name", st, b)

	st, b = do("POST", nsPath, obj(api, "Widget", "Bad_Name", "demo", map[string]any{"size": 1}), "")
	rec("create/invalid_name", st, b)

	st, b = do("POST", nsPath, obj(api, "Gadget", "wrongkind", "demo", map[string]any{"size": 1}), "")
	rec("create/wrong_kind", st, b)

	st, b = do("POST", nsPath, map[string]any{
		"apiVersion": "demo.tenon.io/v2", "kind": "Widget",
		"metadata": map[string]any{"name": "wrongversion", "namespace": "demo"},
		"spec":     map[string]any{"size": 1},
	})
	rec("create/wrong_apiVersion", st, b)

	st, b = do("POST", nsPath, map[string]any{
		"apiVersion": api, "kind": "Widget",
		"metadata": map[string]any{"name": "unknowns", "namespace": "demo"},
		"spec":     map[string]any{"size": 1, "bogus": true},
		"junk":     "top",
	})
	rec("create/unknown_fields_pruned", st, b)

	// Server-side application of x-kubernetes-preserve-unknown-fields.
	st, b = do("POST", nsPath, obj(api, "Widget", "wfree", "demo", map[string]any{
		"size": 1, "free": map[string]any{"any": "thing", "nested": map[string]any{"x": 1}},
	}))
	rec("create/preserve_unknown", st, b)

	// kube emits managedFields; Tenon has none (documented intentional difference).
	st, b = do("POST", nsPath, obj(api, "Widget", "wmf", "demo", map[string]any{"size": 1}))
	rec("managed_fields/create", st, b, map[string]any{"has_managed_fields": hasKey(b, "managedFields")})

	st, b = do("POST", nsPath, obj(api, "Widget", "badtype", "demo", map[string]any{"size": "x"}))
	rec("create/schema_type_error", st, b)

	st, b = do("POST", nsPath, obj(api, "Widget", "missingreq", "demo", map[string]any{}))
	rec("create/missing_required", st, b)

	st, b = do("POST", nsPath, obj(api, "Widget", "badenum", "demo", map[string]any{"size": 1, "mode": "c"}))
	rec("create/enum_error", st, b)

	st, b = do("POST", nsPath, map[string]any{
		"apiVersion": api, "kind": "Widget",
		"metadata": map[string]any{"name": "nswrong", "namespace": "other"},
		"spec":     map[string]any{"size": 1},
	})
	rec("create/namespace_mismatch", st, b)

	st, b = do("POST", nsPath, obj(api, "Widget", "w1", "demo", map[string]any{"size": 1}))
	rec("create/already_exists", st, b)
	rec("create/already_exists_details", st, b, map[string]any{"details": statusDetails(b)})

	// ~300 KiB object; both accept it (kube's 1.5 MiB etcd cap vs Tenon's 16 MiB is intentional).
	st, b = do("POST", nsPath, obj(api, "Widget", "wbig", "demo",
		map[string]any{"size": 1, "note": strings.Repeat("x", 300<<10)}))
	rec("create/large_object_300k", st, nil, map[string]any{"note_len": bodyNoteLen(b)})

	// ---- get
	st, b = do("GET", nsPath+"/nope", nil, "")
	rec("get/not_found", st, b)
	rec("get/not_found_details", st, b, map[string]any{"details": statusDetails(b)})
	st, b = do("GET", nsPath+"/w1", nil, "")
	rec("get/ok", st, b)

	// ---- update / OCC
	st, b = do("PUT", nsPath+"/w1", map[string]any{
		"apiVersion": api, "kind": "Widget",
		"metadata": map[string]any{"name": "w1", "resourceVersion": "1"},
		"spec":     map[string]any{"size": 9},
	})
	rec("update/occ_conflict", st, b)

	oldRV := rvW1
	st, b = do("PUT", nsPath+"/w1", obj(api, "Widget", "w1", "demo", map[string]any{"size": 9}))
	rec("update/no_resourceVersion_unconditional", st, b, map[string]any{"rv_changed": rvOf(b) != oldRV})

	st, b = do("PUT", nsPath+"/w1", obj(api, "Widget", "w2", "demo", map[string]any{"size": 9}))
	rec("update/name_mismatch", st, b)

	st, b = do("PUT", nsPath+"/w1", map[string]any{
		"apiVersion": api, "kind": "Widget",
		"metadata": map[string]any{"name": "w1", "namespace": "other"},
		"spec":     map[string]any{"size": 9},
	})
	rec("update/namespace_mismatch", st, b)

	// ---- generation
	st, b = do("POST", nsPath, obj(api, "Widget", "wgen", "demo", map[string]any{"size": 1}), "")
	rec("generation/create", st, b, map[string]any{"generation": genOf(b)})
	genRV := rvOf(b)
	genBody := func(spec map[string]any, labels map[string]any, status map[string]any) map[string]any {
		md := map[string]any{"name": "wgen", "namespace": "demo", "resourceVersion": genRV}
		if labels != nil {
			md["labels"] = labels
		}
		o := map[string]any{"apiVersion": api, "kind": "Widget", "metadata": md, "spec": spec}
		if status != nil {
			o["status"] = status
		}
		return o
	}
	st, b = do("PUT", nsPath+"/wgen", genBody(map[string]any{"size": 2}, nil, nil))
	rec("generation/spec_change", st, b, map[string]any{"generation": genOf(b)})
	genRV = rvOf(b)
	st, b = do("PUT", nsPath+"/wgen", genBody(map[string]any{"size": 2}, map[string]any{"x": "y"}, nil))
	rec("generation/metadata_only", st, b, map[string]any{"generation": genOf(b)})
	genRV = rvOf(b)
	st, b = do("PUT", nsPath+"/wgen", genBody(map[string]any{"size": 2}, map[string]any{"x": "y"}, map[string]any{"ready": true}))
	rec("generation/status_change_no_subresource", st, b, map[string]any{"generation": genOf(b)})
	// Tenon treats status as observed state even without /status. Keep the
	// intentional generation difference out of subsequent list comparisons.
	do("DELETE", nsPath+"/wgen", nil, "")

	// ---- JSON patch
	st, b = do("POST", nsPath, obj(api, "Widget", "wjp", "demo", map[string]any{"size": 1}), "")
	rec("jsonpatch/create", st, b)
	st, b = do("PATCH", nsPath+"/wjp", []any{
		map[string]any{"op": "test", "path": "/spec/size", "value": 999},
	}, "application/json-patch+json")
	rec("jsonpatch/test_failure", st, b)
	st, b = do("PATCH", nsPath+"/wjp", []any{
		map[string]any{"op": "test", "path": "/spec/nope", "value": 1},
	}, "application/json-patch+json")
	rec("jsonpatch/invalid_path", st, b)
	st, b = do("PATCH", nsPath+"/wjp", []any{
		map[string]any{"op": "test", "path": "/spec/size", "value": 1},
		map[string]any{"op": "replace", "path": "/spec/size", "value": 5},
	}, "application/json-patch+json")
	rec("jsonpatch/ok", st, b)

	// ---- merge patch
	st, b = do("PATCH", nsPath+"/wjp", map[string]any{"spec": map[string]any{"note": nil}},
		"application/merge-patch+json")
	rec("mergepatch/null_deletes", st, b)
	st, b = do("PATCH", nsPath+"/wjp", map[string]any{
		"metadata": map[string]any{"resourceVersion": "1"}, "spec": map[string]any{"size": 7},
	}, "application/merge-patch+json")
	rec("mergepatch/rv_mismatch", st, b)
	cur := rvOf(b)
	st, b = do("GET", nsPath+"/wjp", nil, "")
	cur = rvOf(b)
	st, b = do("PATCH", nsPath+"/wjp", map[string]any{
		"metadata": map[string]any{"resourceVersion": cur}, "spec": map[string]any{"size": 7},
	}, "application/merge-patch+json")
	rec("mergepatch/rv_match", st, b)
	st, b = do("PATCH", nsPath+"/wjp", map[string]any{"spec": map[string]any{"size": 8}},
		"application/strategic-merge-patch+json")
	rec("patch/strategic_unsupported", st, b)
	// PATCH requires a patch media type; plain JSON is not one.
	st, b = do("PATCH", nsPath+"/wjp", map[string]any{"spec": map[string]any{"size": 8}},
		"application/json")
	rec("patch/plain_json_ctype", st, b)
	st, b = do("PATCH", nsPath+"/wjp", map[string]any{"spec": map[string]any{"size": 8}},
		"application/octet-stream")
	rec("patch/bad_ctype", st, b)

	// ---- delete
	st, b = do("POST", nsPath, obj(api, "Widget", "wdel", "demo", map[string]any{"size": 1}), "")
	rec("delete/create", st, b)
	st, b = do("DELETE", nsPath+"/wdel", nil, "")
	rec("delete/plain", st, b)
	st, b = do("GET", nsPath+"/wdel", nil, "")
	rec("delete/plain_gone", st, b)

	st, b = do("POST", nsPath, obj(api, "Widget", "wdup", "demo", map[string]any{"size": 1}), "")
	rec("delete/uid_precondition_create", st, b)
	st, b = do("DELETE", nsPath+"/wdup", map[string]any{"preconditions": map[string]any{"uid": "bogus"}}, "")
	rec("delete/uid_precondition_mismatch", st, b)

	st, b = do("POST", nsPath, obj(api, "Widget", "wdrp", "demo", map[string]any{"size": 1}), "")
	rec("delete/rv_precondition_create", st, b)
	st, b = do("DELETE", nsPath+"/wdrp", map[string]any{
		"preconditions": map[string]any{"resourceVersion": "1"},
	}, "")
	rec("delete/rv_precondition_mismatch", st, b)

	st, b = do("POST", nsPath, obj(api, "Widget", "wprop", "demo", map[string]any{"size": 1}), "")
	rec("delete/propagation_create", st, b)
	st, b = do("DELETE", nsPath+"/wprop", map[string]any{"propagationPolicy": "Background"}, "")
	rec("delete/propagation_tolerated", st, b)

	st, b = do("POST", nsPath, obj(api, "Widget", "wgrace", "demo", map[string]any{"size": 1}))
	st, b = do("DELETE", nsPath+"/wgrace?gracePeriodSeconds=0", nil, "")
	rec("delete/grace_zero", st, b)

	st, b = do("POST", nsPath, map[string]any{
		"apiVersion": api, "kind": "Widget",
		"metadata": map[string]any{"name": "wfin", "namespace": "demo",
			"finalizers": []any{"example.com/f"}},
		"spec": map[string]any{"size": 1},
	})
	rec("finalizer/create", st, b)
	st, b = do("DELETE", nsPath+"/wfin", nil, "")
	rec("finalizer/delete_sets_timestamp", st, b, map[string]any{
		"has_deletionTimestamp": hasKey(b, "deletionTimestamp"),
	})
	st, b = do("GET", nsPath+"/wfin", nil, "")
	rec("finalizer/still_readable", st, b)
	finRV := rvOf(b)
	st, b = do("PUT", nsPath+"/wfin", map[string]any{
		"apiVersion": api, "kind": "Widget",
		"metadata": map[string]any{"name": "wfin", "namespace": "demo",
			"resourceVersion": finRV, "finalizers": []any{}},
		"spec": map[string]any{"size": 1},
	})
	rec("finalizer/remove_completes_delete", st, b)
	st, b = do("GET", nsPath+"/wfin", nil, "")
	rec("finalizer/gone", st, b)

	st, b = do("DELETE", nsPath+"/wfin", nil, "")
	rec("delete/already_gone", st, b)
	st, b = do("DELETE", nsPath+"/doesnotexist", nil, "")
	rec("delete/missing", st, b)

	// ---- deletecollection
	for _, n := range []string{"dc1", "dc2"} {
		st, b = do("POST", nsPath, map[string]any{
			"apiVersion": api, "kind": "Widget",
			"metadata": map[string]any{"name": n, "namespace": "demo", "labels": map[string]any{"app": "dcol"}},
			"spec":     map[string]any{"size": 1},
		})
		rec("deletecollection/create_"+n, st, b)
	}
	st, b = do("DELETE", nsPath+"?labelSelector=app%3Ddcol", nil, "")
	rec("deletecollection/delete", st, b)
	st, b = do("GET", nsPath+"?labelSelector=app%3Ddcol", nil, "")
	rec("deletecollection/after", st, b)
	st, b = do("DELETE", nsPath+"?labelSelector=app%20in%20dcol", nil, "")
	rec("deletecollection/bad_selector", st, b)
	// dryRun=All must evaluate every delete without removing anything.
	for _, n := range []string{"dcdry1", "dcdry2"} {
		st, b = do("POST", nsPath, map[string]any{
			"apiVersion": api, "kind": "Widget",
			"metadata": map[string]any{"name": n, "namespace": "demo", "labels": map[string]any{"app": "dcdry"}},
			"spec":     map[string]any{"size": 1},
		})
	}
	st, b = do("DELETE", nsPath+"?labelSelector=app%3Ddcdry&dryRun=All", nil, "")
	rec("deletecollection/dry_run", st, b)
	st, b = do("GET", nsPath+"?labelSelector=app%3Ddcdry", nil, "")
	rec("deletecollection/dry_run_persisted", st, b)

	// ---- list selectors
	labels := []map[string]any{
		{"app": "web", "tier": "frontend"},
		{"app": "web", "tier": "db"},
		{"app": "api"},
		{"app": "web"},
	}
	for i, l := range labels {
		n := fmt.Sprintf("ls%d", i+1)
		st, b = do("POST", nsPath, map[string]any{
			"apiVersion": api, "kind": "Widget",
			"metadata": map[string]any{"name": n, "namespace": "demo", "labels": l},
			"spec":     map[string]any{"size": 1},
		})
		rec("list/create_"+n, st, b)
	}
	for _, tc := range []struct{ name, q string }{
		{"eq", "labelSelector=app%3Dweb"},
		{"ne", "labelSelector=app%21%3Dweb"},
		{"in", "labelSelector=app%20in%20%28web%2Capi%29"},
		{"notin", "labelSelector=app%20notin%20%28web%29"},
		{"exists", "labelSelector=tier"},
		{"field_name", "fieldSelector=metadata.name%3Dls1"},
		{"field_name_ne", "fieldSelector=metadata.name%21%3Dls1"},
	} {
		st, b = do("GET", nsPath+"?"+tc.q, nil, "")
		rec("list/"+tc.name, st, b)
	}
	st, b = do("GET", nsPath+"?limit=2", nil, "")
	page1 := listNames(b)
	var page2 []string
	if cont, ok := continueOf(b); ok {
		st, b = do("GET", nsPath+"?limit=2&continue="+cont, nil, "")
		page2 = listNames(b)
	}
	seen := map[string]bool{}
	for _, n := range page1 {
		seen[n] = true
	}
	overlap := false
	for _, n := range page2 {
		if seen[n] {
			overlap = true
		}
		seen[n] = true
	}
	rec("list/limit_pages", 200, nil, map[string]any{
		"page1": len(page1), "page2": len(page2), "distinct": len(seen), "overlap": overlap,
	})
	st, b = do("GET", nsPath+"?resourceVersion=0", nil, "")
	rec("list/resourceVersion0", st, b)

	// pagination and selector edge cases
	st, b = do("GET", nsPath+"?limit=0", nil, "")
	rec("list/limit_zero", st, b)
	st, b = do("GET", nsPath+"?limit=2&continue=not-a-token", nil, "")
	rec("list/invalid_continue", st, b)
	st, b = do("GET", nsPath+"?limit=2&labelSelector=app%3Dweb", nil, "")
	if cont, ok := continueOf(b); ok {
		st, b = do("GET", nsPath+"?limit=2&continue="+cont+"&labelSelector=app%3Dapi", nil, "")
		rec("list/continue_changed_selector", st, b)
	}
	for _, tc := range []struct{ name, q string }{
		{"bad_label_syntax", "labelSelector=app%20in%20web"},
		{"bad_field_syntax", "fieldSelector=metadata.name%3D"},
		{"unsupported_field", "fieldSelector=spec.size%3D1"},
		{"field_namespace", "fieldSelector=metadata.namespace%3Ddemo"},
	} {
		st, b = do("GET", nsPath+"?"+tc.q, nil, "")
		rec("list/"+tc.name, st, b)
	}

	// ---- watch (update + delete event types)
	st, b = do("POST", nsPath, obj(api, "Widget", "wwatch", "demo", map[string]any{"size": 1}), "")
	rec("watch/create", st, b)
	st, b = do("GET", nsPath+"/wwatch", nil, "")
	watchRV := rvOf(b)
	events := map[string]any{}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	done := make(chan map[string]any, 1)
	go func() {
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET",
			strings.TrimRight(baseURL, "/")+nsPath+"?watch=1&resourceVersion="+watchRV+"&timeoutSeconds=5", nil)
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			done <- map[string]any{"error": err.Error()}
			return
		}
		defer resp.Body.Close()
		var types []any
		dec := json.NewDecoder(resp.Body)
		for len(types) < 2 {
			var ev map[string]any
			if err := dec.Decode(&ev); err != nil {
				break
			}
			types = append(types, map[string]any{"type": ev["type"], "name": itemName(ev["object"])})
		}
		done <- map[string]any{"events": types}
	}()
	time.Sleep(500 * time.Millisecond)
	_, wb := do("GET", nsPath+"/wwatch", nil, "")
	wb2 := obj(api, "Widget", "wwatch", "demo", map[string]any{"size": 2})
	wb2["metadata"].(map[string]any)["resourceVersion"] = rvOf(wb)
	do("PUT", nsPath+"/wwatch", wb2)
	do("DELETE", nsPath+"/wwatch", nil, "")
	events = <-done
	rec("watch/update_delete_events", 200, nil, events)

	// ADDED/MODIFIED/DELETED starting at a list resourceVersion.
	st, b = do("GET", nsPath, nil, "")
	listRV := rvOf(b)
	addEvs := map[string]any{}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 6*time.Second)
	done2 := make(chan map[string]any, 1)
	go func() {
		defer cancel2()
		req, _ := http.NewRequestWithContext(ctx2, "GET",
			strings.TrimRight(baseURL, "/")+nsPath+"?watch=1&resourceVersion="+listRV+"&timeoutSeconds=5", nil)
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			done2 <- map[string]any{"error": err.Error()}
			return
		}
		defer resp.Body.Close()
		var types []any
		dec := json.NewDecoder(resp.Body)
		for len(types) < 3 {
			var ev map[string]any
			if err := dec.Decode(&ev); err != nil {
				break
			}
			types = append(types, map[string]any{"type": ev["type"], "name": itemName(ev["object"])})
		}
		done2 <- map[string]any{"events": types}
	}()
	time.Sleep(500 * time.Millisecond)
	do("POST", nsPath, obj(api, "Widget", "wwatch2", "demo", map[string]any{"size": 1}))
	_, wb = do("GET", nsPath+"/wwatch2", nil, "")
	wb3 := obj(api, "Widget", "wwatch2", "demo", map[string]any{"size": 3})
	wb3["metadata"].(map[string]any)["resourceVersion"] = rvOf(wb)
	do("PUT", nsPath+"/wwatch2", wb3)
	do("DELETE", nsPath+"/wwatch2", nil, "")
	addEvs = <-done2
	rec("watch/add_modified_deleted", 200, nil, addEvs)

	// ---- validation
	st, b = do("POST", nsPath, map[string]any{
		"apiVersion": api, "kind": "Widget",
		"metadata": map[string]any{"name": "badlabel", "namespace": "demo",
			"labels": map[string]any{"bad key!": "v"}},
		"spec": map[string]any{"size": 1},
	})
	rec("validation/bad_label_key", st, b)
	st, b = do("POST", nsPath, map[string]any{
		"apiVersion": api, "kind": "Widget",
		"metadata": map[string]any{"name": "badann", "namespace": "demo",
			"annotations": map[string]any{"Bad Key!": "v"}},
		"spec": map[string]any{"size": 1},
	})
	rec("validation/bad_annotation_key", st, b)

	// ---- content type / routing
	st, b = do("POST", nsPath, obj(api, "Widget", "cttext", "demo", map[string]any{"size": 1}), "text/plain")
	rec("content_type/text_plain", st, b)
	st, b = do("POST", nsPath, string(mustJSON(obj(api, "Widget", "ctyaml", "demo", map[string]any{"size": 1}))), "application/yaml")
	rec("content_type/yaml", st, b)
	st, b = do("GET", base+"/namespaces/demo/nopes", nil, "")
	rec("routing/unknown_resource", st, b)
	st, b = do("POST", nsPath+"/w1", obj(api, "Widget", "w1", "demo", map[string]any{"size": 1}))
	rec("routing/method_not_allowed", st, b)

	// ---- dry run
	st, b = do("POST", nsPath+"?dryRun=All", obj(api, "Widget", "wdry", "demo", map[string]any{"size": 1}), "")
	rec("dryrun/create", st, b)
	st, b = do("GET", nsPath+"/wdry", nil, "")
	rec("dryrun/persisted", st, b)
	st, b = do("DELETE", nsPath+"/wdefault?dryRun=All", nil, "")
	rec("dryrun/delete", st, b)
	st, b = do("GET", nsPath+"/wdefault", nil, "")
	rec("dryrun/delete_persisted", st, b)
	cur = rvOf(b)
	st, b = do("PUT", nsPath+"/wdefault?dryRun=All", map[string]any{
		"apiVersion": api, "kind": "Widget",
		"metadata": map[string]any{"name": "wdefault", "namespace": "demo", "resourceVersion": cur},
		"spec":     map[string]any{"size": 42},
	})
	rec("dryrun/update", st, b)
	st, b = do("GET", nsPath+"/wdefault", nil, "")
	rec("dryrun/update_persisted", st, b)
	st, b = do("PATCH", nsPath+"/wdefault?dryRun=All",
		map[string]any{"spec": map[string]any{"size": 43}}, "application/merge-patch+json")
	rec("dryrun/patch", st, b)
	st, b = do("GET", nsPath+"/wdefault", nil, "")
	rec("dryrun/patch_persisted", st, b)

	// ---- cluster-scoped
	clusterPath := base + "/gadgets"
	st, b = do("POST", clusterPath, obj(api, "Gadget", "g1", "", map[string]any{"size": 1}))
	rec("cluster/create", st, b)
	st, b = do("GET", clusterPath+"/g1", nil, "")
	rec("cluster/get", st, b)
	st, b = do("GET", clusterPath+"?labelSelector=app%3Dnone", nil, "")
	rec("cluster/list_empty", st, b)

	// ---- discovery
	st, b = do("GET", "/apis/demo.tenon.io/v1", nil, "")
	rec("discovery/resource_list", st, b)

	// kubectl get asks for a server-side Table, even without custom columns.
	accept = "application/json;as=Table;g=meta.k8s.io;v=v1"
	st, b = do("GET", nsPath+"?limit=2", nil, "")
	rec("table/list_accept", st, nil, map[string]any{"kind": bodyKind(b)})
	accept = ""
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	must(err)
	return b
}

func hasKey(v any, key string) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	if md, ok := m["metadata"].(map[string]any); ok {
		_, ok := md[key]
		return ok
	}
	return false
}

// statusDetails extracts the descriptive Status.details fields this script compares explicitly.
func statusDetails(v any) map[string]any {
	m, _ := v.(map[string]any)
	d, _ := m["details"].(map[string]any)
	out := map[string]any{}
	for _, k := range []string{"name", "group", "kind"} {
		out[k] = d[k]
	}
	return out
}

func bodyKind(v any) any {
	m, _ := v.(map[string]any)
	return m["kind"]
}

func bodyNoteLen(v any) int {
	m, _ := v.(map[string]any)
	s, _ := m["spec"].(map[string]any)
	n, _ := s["note"].(string)
	return len(n)
}

func listNames(v any) []string {
	m, _ := v.(map[string]any)
	items, _ := m["items"].([]any)
	out := make([]string, 0, len(items))
	for _, i := range items {
		out = append(out, itemName(i))
	}
	return out
}

func continueOf(v any) (string, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return "", false
	}
	md, ok := m["metadata"].(map[string]any)
	if !ok {
		return "", false
	}
	c, ok := md["continue"].(string)
	return c, ok && c != ""
}

// ---------------------------------------------------------------- compare

func compare(args []string) {
	if len(args) < 2 {
		usage()
	}
	a := readResult(args[0])
	b := readResult(args[1])
	allowed := map[string]bool{}
	for _, n := range args[2:] {
		allowed[n] = true
	}
	names := map[string]bool{}
	for n := range a {
		names[n] = true
	}
	for n := range b {
		names[n] = true
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	diff := 0
	for _, n := range sorted {
		av, aok := a[n]
		bv, bok := b[n]
		if !aok || !bok || !jsonEqual(av, bv) {
			if allowed[n] {
				fmt.Printf("INTENTIONAL %s\n", n)
				continue
			}
			diff++
			fmt.Printf("DIFF %s\n", n)
			if !aok {
				fmt.Printf("  kube:  <missing>\n")
			} else {
				fmt.Printf("  kube:  %s\n", compact(av))
			}
			if !bok {
				fmt.Printf("  tenon: <missing>\n")
			} else {
				fmt.Printf("  tenon: %s\n", compact(bv))
			}
		}
	}
	fmt.Printf("\n%d/%d cases differ\n", diff, len(sorted))
	if diff > 0 {
		os.Exit(1)
	}
}

func readResult(path string) map[string]any {
	b, err := os.ReadFile(path)
	must(err)
	var m map[string]any
	must(json.Unmarshal(b, &m))
	return m
}

func compact(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func jsonEqual(a, b any) bool { return compact(a) == compact(b) }
