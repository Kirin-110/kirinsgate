package ui

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/app"
	"github.com/Kirin-110/kirinsgate/internal/tzcheck"
)

// ExtPorts are tried in order so WSL2 mirrored-mode port blocks never break the extension link.
var ExtPorts = []string{"47833", "41833", "35833", "29833"}

const ExtPort = "47833"

// StartExt serves GET /ext/v1/state on the first free loopback port from ExtPorts.
func (s *Server) StartExt(ctx context.Context) {
	var ln net.Listener
	var port string
	for _, p := range ExtPorts {
		var err error
		ln, err = net.Listen("tcp4", "127.0.0.1:"+p)
		if err == nil {
			port = p
			break
		}
	}
	if ln == nil {
		app.Logf("browser extension: all ports %v are busy", ExtPorts)
		return
	}
	s.extPort = port
	app.Logf("browser extension API listening on 127.0.0.1:%s", port)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ext/v1/state", s.extState)
	srv := &http.Server{Handler: extGuard(port, mux), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	go func() { _ = srv.Serve(ln) }()
}

func extGuard(port string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "127.0.0.1:"+port && r.Host != "localhost:"+port {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		o := r.Header.Get("Origin")
		if o != "" && !strings.HasPrefix(o, "chrome-extension://") && !strings.HasPrefix(o, "moz-extension://") {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Vary", "Origin")
		}
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) extState(w http.ResponseWriter, _ *http.Request) {
	snap := s.G.Snapshot(time.Now())
	st, reason := panelStatus(snap), snap.Reason
	if !snap.Paused() {
		for _, g := range snap.Groups {
			if g.Key == "" {
				st, reason = [...]string{"starting", "ok", "frozen", "blocked"}[g.Status], g.Reason
			}
		}
	}
	pause := st == "frozen" || st == "blocked" || st == "starting"
	why := ""
	if pause {
		why = reasonText(reason, snap.Others)
	}
	var tz *tzcheck.Status
	if snap.Config.CheckTimezone && snap.Country != "" {
		z := tzcheck.Check(snap.Country)
		tz = &z
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"kirinsgate":   s.Version,
		"port":         s.extPort,
		"status":       st,
		"pause":        pause,
		"reason":       why,
		"ip":           snap.IP,
		"country":      countryOf(snap.Country),
		"ip6":          snap.IP6,
		"stun_servers": snap.Config.Infra.EffectiveSTUNServers(),
		"timezone":     tz,
	})
}
