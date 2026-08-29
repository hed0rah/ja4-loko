package server

import (
	"net"
	"sort"
	"sync"
	"time"

	"github.com/hed0rah/ja4-loko/internal/intel"
)

// Caps bound the store's memory against a client that cycles fingerprints or spoofs
// source addresses. A real deployment sees far fewer of each.
const (
	maxStatsEntries = 16384
	maxPeersPerJA4  = 8192
)

// Store aggregates observed connections by JA4, in memory. It is the ja4-loko analog
// of Cloudflare's "JA4 Signals": a stable key (the JA4) with per-fingerprint
// population stats that a single connection cannot reveal.
type Store struct {
	mu    sync.Mutex
	byJA4 map[string]*stat
}

type stat struct {
	count     int
	first     time.Time
	last      time.Time
	peers     map[string]struct{}
	userAgent string
	labels    []intel.Match
}

// StatView is the JSON shape returned by /stats.
type StatView struct {
	JA4         string        `json:"ja4"`
	Count       int           `json:"count"`
	UniquePeers int           `json:"unique_peers"`
	FirstSeen   time.Time     `json:"first_seen"`
	LastSeen    time.Time     `json:"last_seen"`
	UserAgent   string        `json:"user_agent,omitempty"`
	Labels      []intel.Match `json:"labels,omitempty"`
}

// NewStore returns an empty store.
func NewStore() *Store {
	return &Store{byJA4: make(map[string]*stat)}
}

// Record folds one connection's result into the aggregates.
func (s *Store) Record(res Result) {
	if res.JA4 == "" {
		return
	}
	peer := res.Peer
	if host, _, err := net.SplitHostPort(res.Peer); err == nil {
		peer = host
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.byJA4[res.JA4]
	if st == nil {
		// bound the number of distinct fingerprints tracked; a client cycling its
		// ClientHello shape must not grow the map without limit.
		if len(s.byJA4) >= maxStatsEntries {
			return
		}
		st = &stat{first: res.Time, peers: make(map[string]struct{})}
		s.byJA4[res.JA4] = st
	}
	st.count++
	st.last = res.Time
	// bound the unique-peer set per fingerprint (spoofable source IPs)
	if len(st.peers) < maxPeersPerJA4 {
		st.peers[peer] = struct{}{}
	}
	if res.UserAgent != "" {
		st.userAgent = res.UserAgent
	}
	if len(res.Labels) > 0 {
		st.labels = res.Labels
	}
}

// Snapshot returns the current aggregates, most-seen first.
func (s *Store) Snapshot() []StatView {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]StatView, 0, len(s.byJA4))
	for ja4, st := range s.byJA4 {
		out = append(out, StatView{
			JA4:         ja4,
			Count:       st.count,
			UniquePeers: len(st.peers),
			FirstSeen:   st.first,
			LastSeen:    st.last,
			UserAgent:   st.userAgent,
			Labels:      st.labels,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}
