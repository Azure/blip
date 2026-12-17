package main

import (
	"testing"
	"time"

	"github.com/anishathalye/porcupine"
)

func TestCreateCanCommitAfterTimeout(t *testing.T) {
	h := &History{Ops: []Op{
		{Key: "k", Kind: KindCreate, Call: 1, RealReturn: 2, InVal: 7, Out: OutInfo},
		{Key: "k", Kind: KindGet, Call: 3, RealReturn: 4, Out: OutFail, Code: 404},
		{Key: "k", Kind: KindGet, Call: 5, RealReturn: 6, Out: OutInfo},
		{Key: "k", Kind: KindGet, Call: 7, RealReturn: 8, Out: OutOk, OutVal: 7, OutRV: 9},
	}}
	if r, _ := porcupine.CheckOperationsVerbose(makeModel(), toOperations(h), 5*time.Second); r != porcupine.Ok {
		t.Fatalf("late create rejected: %v", r)
	}
}

// Shape of the p1-s1 history (jkey-11): an indeterminate held delete keeps the value but changes
// the rv, so a concurrent CAS patch built from the old rv may fail its `test` with 422.
func TestPatch422AfterIndeterminateHeldDelete(t *testing.T) {
	h := &History{Ops: []Op{
		{Client: 0, Key: "k", Kind: KindCreate, Call: 1, RealReturn: 2, InVal: 7, InFin: true, Out: OutOk, OutRV: 5, OutVal: 7, OutFin: true},
		{Client: 1, Key: "k", Kind: KindDelete, Call: 3, RealReturn: 9, InRV: 5, HasRV: true, Out: OutInfo, Code: 504},
		{Client: 2, Key: "k", Kind: KindPatch, Call: 4, RealReturn: 8, InVal: 7, InNew: 8, InRV: 5, HasRV: true, Out: OutFail, Code: 422},
	}}
	if r, _ := porcupine.CheckOperationsVerbose(makeModel(), toOperations(h), 5*time.Second); r != porcupine.Ok {
		t.Fatalf("valid history rejected: %v", r)
	}
	h.Ops = append(h.Ops[:1], h.Ops[2]) // without the delete nothing justifies the 422
	if r, _ := porcupine.CheckOperationsVerbose(makeModel(), toOperations(h), 5*time.Second); r != porcupine.Illegal {
		t.Fatalf("unjustified 422 accepted: %v", r)
	}
}
