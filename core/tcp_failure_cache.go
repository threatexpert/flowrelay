package core

import (
	"container/list"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type synIdentity struct {
	tuple    stack.TransportEndpointID
	sequence uint32
}

type timedRefusal struct {
	syn   synIdentity
	until time.Time
}

// The listener serializes changes to this FIFO. All entries have the same
// lifetime, so expiration order and insertion order coincide.
type refusals struct {
	ttl   time.Duration
	limit int
	order list.List
	known map[synIdentity]struct{}
}

func (r *refusals) pop() {
	head := r.order.Front()
	delete(r.known, head.Value.(timedRefusal).syn)
	r.order.Remove(head)
}

func (r *refusals) contains(syn synIdentity, now time.Time) bool {
	for head := r.order.Front(); head != nil && !now.Before(head.Value.(timedRefusal).until); head = r.order.Front() {
		r.pop()
	}
	_, found := r.known[syn]
	return found
}

func (r *refusals) record(syn synIdentity, now time.Time) {
	if r.contains(syn, now) {
		return
	}
	if r.order.Len() >= r.limit {
		r.pop()
	}
	r.known[syn] = struct{}{}
	r.order.PushBack(timedRefusal{syn: syn, until: now.Add(r.ttl)})
}
