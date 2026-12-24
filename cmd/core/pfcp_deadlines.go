package core

import (
	"container/heap"
	"time"
)

// A pending request has exactly one deadline, except while its first release
// write is outstanding. transport.mu owns both the heap and sequence index.
type requestDeadlines []*pendingRequest

func (h requestDeadlines) Len() int           { return len(h) }
func (h requestDeadlines) Less(i, j int) bool { return h[i].retryAt.Before(h[j].retryAt) }
func (h requestDeadlines) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIndex = i
	h[j].heapIndex = j
}
func (h *requestDeadlines) Push(x any) {
	r := x.(*pendingRequest)
	r.heapIndex = len(*h)
	*h = append(*h, r)
}
func (h *requestDeadlines) Pop() any {
	i := len(*h) - 1
	r := (*h)[i]
	(*h)[i] = nil
	*h = (*h)[:i]
	r.heapIndex = -1
	return r
}

func (s *transportState) unschedule(r *pendingRequest) {
	i := r.heapIndex
	if i >= 0 && i < len(s.deadlines) && s.deadlines[i] == r {
		heap.Remove(&s.deadlines, i)
	}
}
func (s *transportState) schedule(r *pendingRequest, sent time.Time) {
	r.lastSent = sent
	r.retryAt = sent.Add(r.interval)
	if r.heapIndex < 0 {
		heap.Push(&s.deadlines, r)
	} else {
		heap.Fix(&s.deadlines, r.heapIndex)
	}
}

// Retired reports must release capacity on the next maintenance pass even
// when T1 is far in the future. Local release owns its outstanding reports
// until delivery completes (TS 29.244 V20.2.0 §§6.3.5.2 and 6.4).
func (s *transportState) retireReports(b *sessionBinding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.reports[b] {
		if r.retiredSession() {
			r.retryAt = time.Time{}
			heap.Fix(&s.deadlines, r.heapIndex)
		}
	}
}

type releaseWrite struct {
	request *pendingRequest
	sent    time.Time
}

// A canceled sender must be able to return without reacquiring either PFCP
// lock. Drain only completed writes, even when a different socket is stalled.
func (s *transportState) suspendRelease(r *pendingRequest) *admittedRequest {
	s.unschedule(r)
	finished := func(sent time.Time) {
		s.writesMu.Lock()
		s.writes = append(s.writes, releaseWrite{r, sent})
		s.writesMu.Unlock()
	}
	return &admittedRequest{r.wire, r.typ, r.peer, r.socket, r.trace, finished}
}

func (s *transportState) takeWrites() []releaseWrite {
	s.writesMu.Lock()
	defer s.writesMu.Unlock()
	writes := s.writes
	s.writes = nil
	return writes
}
