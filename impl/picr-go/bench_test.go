package picr

import (
	"encoding/binary"
	"runtime"
	"sort"
	"strconv"
	"testing"
	"time"
)

// Benchmarks mirroring impl/picr-core/examples/bench.rs. Run with:
//
//	go test -run '^$' -bench . -benchmem -count 5

const (
	benchNow          Time = 20_000_000
	benchBigCap            = 1_000_000
	benchNewPeerBatch      = 2_048
)

// benchKey is the stand-in for a peer identity, matching the Rust
// bench's [u8; 32] key: the index in the first 8 bytes, big endian.
func benchKey(i int) [32]byte {
	var k [32]byte
	binary.BigEndian.PutUint64(k[:8], uint64(i))
	return k
}

func benchSession(suite SuiteID, bound bool) Session {
	s := suite
	return Session{
		Time:                  benchNow + 200,
		IdentityAuthenticated: true,
		Suite:                 &s,
		BindingVerified:       bound,
	}
}

func benchOffer(n int) Offer {
	suites := make([]SuiteID, n)
	for i := range suites {
		suites[i] = GroupPrivateUseStart + SuiteID(i)
	}
	return NewOffer(1, suites)
}

// benchFill restores n live (or all stale, when live is false) pins,
// matching fill() in bench.rs.
func benchFill[K comparable](st *PinStore[K], n int, live bool, key func(int) K) {
	pin := Pin{Level: 3, Binding: true, LastRefreshed: benchNow - 100}
	if !live {
		pin.LastRefreshed = 1
	}
	for i := 0; i < n; i++ {
		if !st.Restore(key(i), pin, benchNow) {
			panic("benchmark restore failed")
		}
	}
	if st.Len() != n {
		panic("unexpected benchmark occupancy")
	}
}

func benchStore(size int) *PinStore[[32]byte] {
	policy := DefaultPinPolicy()
	policy.Capacity = benchBigCap
	st, err := NewPinStore[[32]byte](policy)
	if err != nil {
		panic(err)
	}
	benchFill(st, size, true, benchKey)
	return st
}

func BenchmarkOfferEncode(b *testing.B) {
	for _, n := range []int{1, 4, 16} {
		n := n
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			offer := benchOffer(n)
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := offer.Encode(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkOfferDecode(b *testing.B) {
	for _, n := range []int{1, 4, 16} {
		n := n
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			offer := benchOffer(n)
			buf, err := offer.Encode()
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := DecodeOffer(buf); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	reg := StandardRegistry()
	initiator := NewOffer(1, []SuiteID{
		GroupX25519MLKEM768, GroupMLKEM768, GroupX25519,
	})
	responder := NewOffer(2, []SuiteID{
		GroupX25519MLKEM768, GroupX25519, GroupSECP384R1MLKEM1024,
	})
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Verify(initiator, responder, GroupX25519MLKEM768, reg); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkPinStoreObserveNewPeer measures Observe on a fresh peer
// each iteration. Go has no fixed iteration count like the Rust bench,
// so every benchNewPeerBatch inserts the batch's keys are Reset outside
// the timed region to keep the store at `size` peers.
func BenchmarkPinStoreObserveNewPeer(b *testing.B) {
	for _, size := range []int{1_000, 100_000} {
		size := size
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			reg := StandardRegistry()
			hybrid := benchSession(GroupX25519MLKEM768, true)
			st := benchStore(size)

			next := size
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if i > 0 && i%benchNewPeerBatch == 0 {
					b.StopTimer()
					for j := next - benchNewPeerBatch; j < next; j++ {
						st.Reset(benchKey(j), benchNow)
					}
					b.StartTimer()
				}
				peer := benchKey(next)
				next++
				st.Observe(peer, hybrid, reg)
			}
		})
	}
}

func BenchmarkPinStoreObserveAccept(b *testing.B) {
	for _, size := range []int{1_000, 100_000} {
		size := size
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			reg := StandardRegistry()
			hybrid := benchSession(GroupX25519MLKEM768, true)
			st := benchStore(size)
			peer := benchKey(0)
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				st.Observe(peer, hybrid, reg)
			}
		})
	}
}

func BenchmarkPinStoreObserveWeakened(b *testing.B) {
	for _, size := range []int{1_000, 100_000} {
		size := size
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			reg := StandardRegistry()
			classical := benchSession(GroupX25519, false)
			st := benchStore(size)
			peer := benchKey(0)
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				st.Observe(peer, classical, reg)
			}
		})
	}
}

// BenchmarkPinStoreFullNoneStale is the capacity edge the
// noStaleBefore bound speeds up: a full store where the bound skips the
// O(n) purge scan. Every iteration is one Observe of a peer that is
// never inserted, so the store state does not change.
func BenchmarkPinStoreFullNoneStale(b *testing.B) {
	reg := StandardRegistry()
	session := benchSession(GroupX25519MLKEM768, true)
	policy := DefaultPinPolicy()
	st, err := NewPinStore[[32]byte](policy)
	if err != nil {
		b.Fatal(err)
	}
	benchFill(st, policy.Capacity, true, benchKey)
	peer := benchKey(policy.Capacity)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		st.Observe(peer, session, reg)
	}
}

// BenchmarkPinStoreFullAllStale mirrors the Rust capacity edge: each
// sample is a single Observe on a freshly filled store where every
// record is stale, so purge removes all of them. The Rust bench takes
// the median of 9 timed reps; this does the same and reports the
// median through ReportMetric.
func BenchmarkPinStoreFullAllStale(b *testing.B) {
	reg := StandardRegistry()
	session := benchSession(GroupX25519MLKEM768, true)
	policy := DefaultPinPolicy()
	const reps = 9
	ns := make([]float64, 0, reps)
	allocs := make([]float64, 0, reps)
	for rep := 0; rep <= reps; rep++ {
		st, err := NewPinStore[[32]byte](policy)
		if err != nil {
			b.Fatal(err)
		}
		benchFill(st, policy.Capacity, false, benchKey)
		var m1, m2 runtime.MemStats
		runtime.ReadMemStats(&m1)
		start := time.Now()
		st.Observe(benchKey(policy.Capacity), session, reg)
		elapsed := time.Since(start)
		runtime.ReadMemStats(&m2)
		if rep == 0 {
			continue // first rep warms the allocator
		}
		ns = append(ns, float64(elapsed.Nanoseconds()))
		allocs = append(allocs, float64(m2.Mallocs-m1.Mallocs))
	}
	sort.Float64s(ns)
	sort.Float64s(allocs)
	b.ReportMetric(ns[reps/2], "ns/op")
	b.ReportMetric(allocs[reps/2], "allocs/op")
}

// BenchmarkMemoryPerPin reports heap growth per stored pin over 100k
// peers, matching memory_per_pin in bench.rs. The Rust bench reads
// VmRSS; Go reports HeapAlloc after a GC on each side, which measures
// live heap rather than resident pages.
func BenchmarkMemoryPerPin(b *testing.B) {
	runtime.GC()
	var m1, m2 runtime.MemStats
	runtime.ReadMemStats(&m1)
	st := benchStore(100_000)
	runtime.GC()
	runtime.ReadMemStats(&m2)
	b.ReportMetric(float64(m2.HeapAlloc-m1.HeapAlloc)/100_000, "B/peer")
	runtime.KeepAlive(st)
}
