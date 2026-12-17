package main

import (
	"fmt"
	"sort"

	"github.com/anishathalye/porcupine"
)

// Kind is a client operation kind. Every op addresses exactly one key, so the linearizability
// check can be partitioned by key.
type Kind int

const (
	KindCreate Kind = iota
	KindGet
	KindUpdate
	KindPatch
	KindDelete
)

func (k Kind) String() string {
	switch k {
	case KindCreate:
		return "create"
	case KindGet:
		return "get"
	case KindUpdate:
		return "update"
	case KindPatch:
		return "patch"
	case KindDelete:
		return "delete"
	}
	return "?"
}

// Outcome classifies what the client is allowed to conclude from the response.
type Outcome int

const (
	OutOk   Outcome = iota // operation returned a normal success
	OutFail                // operation definitely did not take effect (4xx, except 429 handling below)
	OutInfo                // indeterminate: timeout, connection error, 5xx; may or may not have applied
)

func (o Outcome) String() string {
	switch o {
	case OutOk:
		return "ok"
	case OutFail:
		return "fail"
	}
	return "info"
}

// Op is one recorded client operation. Call/Return are monotonic nanoseconds since process start.
// RealReturn is the observed return time; for OutInfo writes the checker uses end-of-history as the
// porcupine return time (the server may still apply the request after the client gave up).
type Op struct {
	Client     int
	Key        string
	Kind       Kind
	Call       int64
	RealReturn int64
	InVal      int64  // create value / patch expected value
	InNew      int64  // update/patch new value
	InRV       uint64 // observed resourceVersion for CAS ops
	HasRV      bool
	InFin      bool // create/update: the object carries the finalizer afterwards
	Out        Outcome
	Code       int
	OutVal     int64
	OutRV      uint64
	OutFin     bool // response object has finalizers
	OutDel     bool // response object has deletionTimestamp
}

func (o Op) String() string {
	if o.Out == OutOk {
		return fmt.Sprintf("%s(%s) -> ok rv=%d val=%d fin=%t del=%t", o.Kind, o.Key, o.OutRV, o.OutVal, o.OutFin, o.OutDel)
	}
	return fmt.Sprintf("%s(%s) -> %s %d", o.Kind, o.Key, o.Out, o.Code)
}

// History is the recorded operation history plus the (constant) label of each key and the
// finalizer keys.
type History struct {
	Ops       []Op
	KeyLabels map[string]string
	Fin       map[string]bool
}

// Note: 429 TooManyRequests is classified as a definite failure by the client: src/api/mod.rs
// acquires the inflight permit before dispatching, so the operation never reached the store.

// ---------------------------------------------------------------- porcupine model

type kvState struct {
	Exists  bool
	Value   int64
	RV      uint64
	RVKnown bool // false: an indeterminate write may have created/updated this key; rv unknown
	Fin     bool // has the finalizer
	Del     bool // deletionTimestamp set (implies Fin: dropping the last finalizer deletes)
}

type modelIn struct {
	Kind  Kind
	Key   string
	Val   int64
	New   int64
	RV    uint64
	HasRV bool
	Fin   bool
}

type modelOut struct {
	Out  Outcome
	Code int
	Val  int64
	RV   uint64
	Fin  bool
	Del  bool
}

func toModelInput(o Op) modelIn {
	return modelIn{Kind: o.Kind, Key: o.Key, Val: o.InVal, New: o.InNew, RV: o.InRV, HasRV: o.HasRV, Fin: o.InFin}
}

func toModelOutput(o Op) modelOut {
	return modelOut{Out: o.Out, Code: o.Code, Val: o.OutVal, RV: o.OutRV, Fin: o.OutFin, Del: o.OutDel}
}

func rvOK(st kvState, in modelIn) bool {
	return !st.RVKnown || !in.HasRV || st.RV == in.RV
}

// updated is the state after an applied update: dropping the finalizer of a deleting object
// completes the delete.
func updated(st kvState, in modelIn, rv uint64, known bool) kvState {
	if st.Del && !in.Fin {
		return kvState{}
	}
	return kvState{Exists: true, Value: in.New, RV: rv, RVKnown: known, Fin: in.Fin, Del: st.Del}
}

// step is a NondeterministicModel step: it returns every state the system could be in after the
// operation. Indeterminate ops therefore contribute two branches: no effect, or the effect the
// server would have produced if it eventually applied the request.
func step(state interface{}, input interface{}, output interface{}) []interface{} {
	st := state.(kvState)
	in := input.(modelIn)
	out := output.(modelOut)
	one := func(s kvState) []interface{} { return []interface{}{s} }
	none := []interface{}{}

	switch in.Kind {
	case KindCreate:
		switch out.Out {
		case OutOk:
			if !st.Exists {
				return one(kvState{Exists: true, Value: in.Val, RV: out.RV, RVKnown: true, Fin: in.Fin})
			}
		case OutFail:
			if out.Code == 409 && st.Exists {
				return one(st)
			}
		case OutInfo:
			// A create cannot succeed when the key already exists.
			res := one(st)
			if !st.Exists {
				res = append(res, kvState{Exists: true, Value: in.Val, RVKnown: false, Fin: in.Fin})
			}
			return res
		}
	case KindGet:
		switch out.Out {
		case OutOk:
			if st.Exists && st.Value == out.Val && (!st.RVKnown || st.RV == out.RV) && st.Fin == out.Fin && st.Del == out.Del {
				return one(kvState{Exists: true, Value: out.Val, RV: out.RV, RVKnown: true, Fin: st.Fin, Del: st.Del})
			}
		case OutFail:
			if out.Code == 404 && !st.Exists {
				return one(st)
			}
		case OutInfo:
			return one(st) // reads have no effect
		}
	case KindUpdate:
		switch out.Out {
		case OutOk:
			if st.Exists && rvOK(st, in) {
				return one(updated(st, in, out.RV, true))
			}
		case OutFail:
			if out.Code == 404 && !st.Exists {
				return one(st)
			}
			if out.Code == 409 && st.Exists && (!st.RVKnown || (in.HasRV && st.RV != in.RV)) {
				return one(st)
			}
		case OutInfo:
			res := one(st)
			if st.Exists && rvOK(st, in) {
				res = append(res, updated(st, in, 0, false))
			}
			return res
		}
	case KindPatch:
		switch out.Out {
		case OutOk:
			if st.Exists && st.Value == in.Val && rvOK(st, in) {
				return one(kvState{Exists: true, Value: in.New, RV: out.RV, RVKnown: true, Fin: st.Fin, Del: st.Del})
			}
		case OutFail:
			if out.Code == 404 && !st.Exists {
				return one(st)
			}
			// A failed JSON-patch `test` is 422 and proves the key changed (value or rv). An
			// unknown rv is a write after the GET the patch was built from (a held delete keeps
			// the value).
			if out.Code == 422 && st.Exists && (st.Value != in.Val || !st.RVKnown || st.RV != in.RV) {
				return one(st)
			}
		case OutInfo:
			res := one(st)
			if st.Exists && st.Value == in.Val && rvOK(st, in) {
				res = append(res, kvState{Exists: true, Value: in.New, RVKnown: false, Fin: st.Fin, Del: st.Del})
			}
			return res
		}
	case KindDelete:
		// Without a finalizer the delete removes the object (Status response, no rv). With one it
		// only sets deletionTimestamp and returns the object at a new rv. The workload never
		// deletes an object that is already deleting.
		held := kvState{Exists: true, Value: st.Value, RV: out.RV, RVKnown: out.Out == OutOk, Fin: true, Del: true}
		switch out.Out {
		case OutOk:
			if st.Exists && rvOK(st, in) && !st.Fin && out.RV == 0 {
				return one(kvState{})
			}
			if st.Exists && rvOK(st, in) && st.Fin && !st.Del && out.RV != 0 && out.Val == st.Value && out.Del {
				return one(held)
			}
		case OutFail:
			if out.Code == 404 && !st.Exists {
				return one(st)
			}
			if out.Code == 409 && st.Exists && (!st.RVKnown || (in.HasRV && st.RV != in.RV)) {
				return one(st)
			}
		case OutInfo:
			res := one(st)
			if st.Exists && rvOK(st, in) && !st.Fin {
				res = append(res, kvState{})
			}
			if st.Exists && rvOK(st, in) && st.Fin && !st.Del {
				res = append(res, held)
			}
			return res
		}
	}
	return none
}

func equalState(a, b interface{}) bool { return a.(kvState) == b.(kvState) }

func hashState(s interface{}) uint64 {
	st := s.(kvState)
	var h uint64 = 1469598103934665603
	mix := func(v uint64) {
		h ^= v
		h *= 1099511628211
	}
	flag := uint64(0)
	if st.Exists {
		flag |= 1
	}
	if st.RVKnown {
		flag |= 2
	}
	if st.Fin {
		flag |= 4
	}
	if st.Del {
		flag |= 8
	}
	mix(flag)
	mix(uint64(st.Value))
	mix(st.RV)
	return h
}

func describeOp(input, output interface{}) string {
	in := input.(modelIn)
	out := output.(modelOut)
	switch out.Out {
	case OutOk:
		return fmt.Sprintf("%s(%s) val=%d rv=%d", in.Kind, in.Key, out.Val, out.RV)
	case OutFail:
		return fmt.Sprintf("%s(%s) failed %d", in.Kind, in.Key, out.Code)
	}
	return fmt.Sprintf("%s(%s) indeterminate", in.Kind, in.Key)
}

func describeState(state interface{}) string {
	st := state.(kvState)
	if !st.Exists {
		return "absent"
	}
	fin := ""
	switch {
	case st.Del:
		fin = " deleting"
	case st.Fin:
		fin = " fin"
	}
	if st.RVKnown {
		return fmt.Sprintf("{%d @%d%s}", st.Value, st.RV, fin)
	}
	return fmt.Sprintf("{%d @unknown%s}", st.Value, fin)
}

func makeModel() porcupine.Model {
	nm := porcupine.NondeterministicModel{
		Init: func() []interface{} { return []interface{}{kvState{}} },
		Step: step,
		Partition: func(history []porcupine.Operation) [][]porcupine.Operation {
			by := map[string][]porcupine.Operation{}
			var order []string
			for _, op := range history {
				k := op.Input.(modelIn).Key
				if _, ok := by[k]; !ok {
					order = append(order, k)
				}
				by[k] = append(by[k], op)
			}
			out := make([][]porcupine.Operation, 0, len(order))
			for _, k := range order {
				out = append(out, by[k])
			}
			return out
		},
		Equal:             equalState,
		Hash:              hashState,
		DescribeOperation: describeOp,
		DescribeState:     describeState,
	}
	return nm.ToModel()
}

// Indeterminate writes may take effect through the end of the history. An
// unanswered GET has no effect or observed value. It can always linearize
// inside its real interval, so don't keep it concurrent with every later op.
func toOperations(h *History) []porcupine.Operation {
	var maxRet int64
	for _, o := range h.Ops {
		if o.RealReturn > maxRet {
			maxRet = o.RealReturn
		}
	}
	ops := make([]porcupine.Operation, 0, len(h.Ops))
	for _, o := range h.Ops {
		ret := o.RealReturn
		if o.Out == OutInfo && o.Kind != KindGet {
			ret = maxRet + 1
		}
		ops = append(ops, porcupine.Operation{
			ClientId: o.Client,
			Input:    toModelInput(o),
			Call:     o.Call,
			Output:   toModelOutput(o),
			Return:   ret,
			Metadata: fmt.Sprintf("%s %s", o.Kind, o.Key),
		})
	}
	return ops
}

// ---------------------------------------------------------------- acked-write index

type ack struct {
	Key  string
	RV   uint64
	Val  int64
	Kind Kind
	Call int64 // invocation time
	At   int64 // real return time
}

type ackIndex struct {
	ByRV       map[uint64]ack
	Writes     []ack // successful writes with an rv, sorted by At
	DeleteAcks map[string][]int64
	// (call, return) of every acked delete, by key.
	DeleteSpans map[string][][2]int64
	Indet       map[string][]int64 // invocation times of indeterminate writes (incl. deletes)
	MaxRV       uint64
}

func buildAcks(ops []Op) *ackIndex {
	ix := &ackIndex{
		ByRV:        map[uint64]ack{},
		DeleteAcks:  map[string][]int64{},
		DeleteSpans: map[string][][2]int64{},
		Indet:       map[string][]int64{},
	}
	for _, o := range ops {
		if o.Out == OutInfo && o.Kind != KindGet {
			ix.Indet[o.Key] = append(ix.Indet[o.Key], o.Call)
			continue
		}
		if o.Out != OutOk || o.Kind == KindGet {
			continue
		}
		if o.Kind == KindDelete && o.OutRV == 0 {
			// Use the invocation time: the DELETED watch event can reach another client before
			// the deleting client receives its HTTP response.
			ix.DeleteAcks[o.Key] = append(ix.DeleteAcks[o.Key], o.Call)
			ix.DeleteSpans[o.Key] = append(ix.DeleteSpans[o.Key], [2]int64{o.Call, o.RealReturn})
			continue
		}
		// Every other acked write has a new rv: create/update/patch, a delete that only set
		// deletionTimestamp, and an update that dropped the finalizer of a deleting object. The
		// last one is a delete at that rv (a DELETED event), so it is not in ByRV.
		a := ack{Key: o.Key, RV: o.OutRV, Val: o.OutVal, Kind: o.Kind, Call: o.Call, At: o.RealReturn}
		if o.OutDel && !o.OutFin {
			ix.DeleteAcks[o.Key] = append(ix.DeleteAcks[o.Key], o.Call)
			ix.DeleteSpans[o.Key] = append(ix.DeleteSpans[o.Key], [2]int64{o.Call, o.RealReturn})
		} else {
			ix.ByRV[a.RV] = a
		}
		ix.Writes = append(ix.Writes, a)
		if a.RV > ix.MaxRV {
			ix.MaxRV = a.RV
		}
	}
	sort.Slice(ix.Writes, func(i, j int) bool { return ix.Writes[i].At < ix.Writes[j].At })
	return ix
}

// deletedBetween: some acked delete may be ordered after a write called at `after` and before
// a frame received at `before`.
func deletedBetween(spans [][2]int64, after, before int64) bool {
	for _, s := range spans {
		if s[1] > after && s[0] < before {
			return true
		}
	}
	return false
}

func hasBefore(times []int64, t int64) bool {
	for _, x := range times {
		if x <= t {
			return true
		}
	}
	return false
}
