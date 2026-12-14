package app

import (
	"context"
	"sync"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/netwatch"
)

// SpeedPoint holds current latency and rolling 24h baseline for one AI service.
type SpeedPoint struct {
	Service    string `json:"service"`
	LatencyMs  int64  `json:"latency_ms"`
	BaselineMs int64  `json:"baseline_ms"`
	Slow       bool   `json:"slow"`
	Error      bool   `json:"error,omitempty"`
}

// SpeedTracker tracks response times to AI services and detects VPN slowdowns.
type SpeedTracker struct {
	mu      sync.Mutex
	samples map[string][]speedSample
	latest  []SpeedPoint
	checked time.Time
}

type speedSample struct {
	at time.Time
	ms int64
}

func NewSpeedTracker() *SpeedTracker {
	return &SpeedTracker{samples: map[string][]speedSample{}}
}

// Measure probes AI services and updates rolling 24h baselines.
func (s *SpeedTracker) Measure(ctx context.Context) []SpeedPoint {
	routes := netwatch.CheckAIRoutes(ctx, nil, nil, 6*time.Second)
	now := time.Now()
	cutoff := now.Add(-24 * time.Hour)

	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SpeedPoint, 0, len(routes))
	for _, r := range routes {
		pt := SpeedPoint{Service: r.Service, LatencyMs: r.LatencyMs, Error: r.Error}
		hist := s.samples[r.Service]
		kept := hist[:0]
		var sum int64
		for _, sm := range hist {
			if sm.at.After(cutoff) {
				kept = append(kept, sm)
				sum += sm.ms
			}
		}
		if !r.Error && r.LatencyMs > 0 {
			kept = append(kept, speedSample{at: now, ms: r.LatencyMs})
			sum += r.LatencyMs
		}
		s.samples[r.Service] = kept
		if len(kept) > 0 {
			pt.BaselineMs = sum / int64(len(kept))
			if !r.Error && pt.BaselineMs > 0 && pt.LatencyMs > pt.BaselineMs*2 && pt.LatencyMs > 400 {
				pt.Slow = true
			}
		}
		out = append(out, pt)
	}
	s.latest = out
	s.checked = now
	return out
}

func (s *SpeedTracker) Snapshot() (points []SpeedPoint, checked time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]SpeedPoint(nil), s.latest...), s.checked
}
