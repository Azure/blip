package main

import "testing"

// Shape of the false positive seen on main: B (k2) returned last but was invoked before A (k3)
// returned; C (k1) returned first and was invoked after A returned.
func TestRVMonoConcurrentNotViolation(t *testing.T) {
	w := func(k string, call, ret int64, rv uint64) Op {
		return Op{Key: k, Kind: KindCreate, Call: call, RealReturn: ret, Out: OutOk, OutRV: rv}
	}
	h := &History{Ops: []Op{w("k3", 1, 3, 10), w("k1", 4, 5, 11), w("k2", 2, 6, 9)}}
	if errs := checkRVMono(h); len(errs) != 0 {
		t.Fatalf("concurrent writes flagged: %v", errs)
	}
	h.Ops[2].Call = 4 // now k2 invoked after k3 returned with a larger rv: real violation
	if errs := checkRVMono(h); len(errs) == 0 {
		t.Fatal("real violation not flagged")
	}
}
