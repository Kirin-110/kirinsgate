package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/Kirin-110/kirinsgate/internal/app"
	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/guard"
	"github.com/Kirin-110/kirinsgate/internal/procs"
)

// runCommand wraps a single CLI command (and its entire child process tree) under
// Kirins;Gate's IP/country rules: paused while the IP isn't allowed, resumed when back,
// or stopped after grace if close_apps is enabled.
func runCommand(cfg *config.Config, args []string) error {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return errors.New("usage: kirinsgate run -- <command> [args...]")
	}
	quiet := os.Getenv("KIRINSGATE_QUIET") == "1"
	if !quiet {
		fmt.Fprintf(os.Stderr, "[Kirins;Gate] protecting command: %s (pauses if VPN/IP drops; set KIRINSGATE_QUIET=1 to hide)\n", args[0])
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	pid := cmd.Process.Pid

	runCfg := cfg.Clone()
	runCfg.Apps = nil
	runCfg.AppRules = nil
	runCfg.CustomApps = []config.CustomApp{{Name: filepath.Base(args[0]), Match: []string{filepath.Base(args[0])}}}

	ctrl := &pidTreeController{base: procs.New(), rootPID: pid}
	r := app.NewRunnerWithProcs(ctx, runCfg, ctrl)
	r.G.OnChange(func(snap guard.Snapshot, evs []guard.Event) {
		if quiet {
			return
		}
		for _, e := range evs {
			switch e.Kind {
			case guard.EvFrozen:
				fmt.Fprintln(os.Stderr, "[Kirins;Gate] VPN/IP not allowed — command paused")
			case guard.EvResumed, guard.EvUnblocked:
				fmt.Fprintln(os.Stderr, "[Kirins;Gate] allowed IP restored — command resumed")
			case guard.EvBlocked:
				fmt.Fprintln(os.Stderr, "[Kirins;Gate] grace expired — command stopped")
			}
		}
	})

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	go r.Run()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case s := <-sig:
		_ = cmd.Process.Signal(s)
		err := <-done
		cancel()
		return err
	case err := <-done:
		cancel()
		return err
	}
}

type pidTreeController struct {
	base    procs.Controller
	rootPID int
}

func (p *pidTreeController) List() ([]procs.Proc, error) {
	all, err := p.base.List()
	if err != nil {
		return nil, err
	}
	children := map[int][]int{}
	byPID := map[int]procs.Proc{}
	for _, pr := range all {
		byPID[pr.PID] = pr
		if pr.PPID != pr.PID {
			children[pr.PPID] = append(children[pr.PPID], pr.PID)
		}
	}
	var out []procs.Proc
	seen := map[int]bool{}
	for q := []int{p.rootPID}; len(q) > 0; q = q[1:] {
		id := q[0]
		if seen[id] {
			continue
		}
		seen[id] = true
		if pr, ok := byPID[id]; ok {
			out = append(out, pr)
		}
		q = append(q, children[id]...)
	}
	return out, nil
}
func (p *pidTreeController) Freeze(pr procs.Proc) error { return p.base.Freeze(pr) }
func (p *pidTreeController) Resume(pr procs.Proc) error { return p.base.Resume(pr) }
func (p *pidTreeController) Close(pr procs.Proc) error  { return p.base.Close(pr) }
func (p *pidTreeController) Kill(pr procs.Proc) error   { return p.base.Kill(pr) }
