package ui

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/app"
)

const (
	popoverWriteTimeout = 500 * time.Millisecond
	popoverQueueSize    = 4
)

type popoverProc struct {
	cmd      *exec.Cmd
	in       io.WriteCloser
	pid      int
	ch       chan string
	stop     chan struct{}
	stopOnce sync.Once
}

func (pr *popoverProc) close() {
	pr.stopOnce.Do(func() {
		close(pr.stop)
		if pr.in != nil {
			_ = pr.in.Close()
		}
	})
}

// popover drives `kirinsgate popover`, the tray window. The process starts with the
// tray and keeps the window loaded but hidden, so a click shows it at once.
type popover struct {
	OnFallback func()

	// Optional test hooks; nil in production.
	newCmd       func() *exec.Cmd
	writeTimeout time.Duration

	mu    sync.Mutex
	proc  *popoverProc
	fails []time.Time
}

// popoverSupported: Linux desktops keep the plain menu.
func popoverSupported() bool { return runtime.GOOS == "darwin" || runtime.GOOS == "windows" }

func withEnv(base []string, overrides ...string) []string {
	keys := make(map[string]struct{}, len(overrides))
	for _, kv := range overrides {
		if k, _, ok := strings.Cut(kv, "="); ok {
			keys[strings.ToUpper(k)] = struct{}{}
		}
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		if k, _, ok := strings.Cut(kv, "="); ok {
			if _, drop := keys[strings.ToUpper(k)]; drop {
				continue
			}
		}
		out = append(out, kv)
	}
	return append(out, overrides...)
}

func popoverCmd(exe string) *exec.Cmd {
	cmd := exec.Command(exe, "popover")
	cmd.Env = withEnv(os.Environ(),
		"KIRINSGATE_CHILD=1",
		"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--no-proxy-server",
	)
	configurePopoverCmd(cmd)
	return cmd
}

func (p *popover) startLocked() error {
	var cmd *exec.Cmd
	if p.newCmd != nil {
		cmd = p.newCmd()
	} else {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		cmd = popoverCmd(exe)
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		_ = in.Close()
		return err
	}
	if err := cmd.Start(); err != nil {
		_ = in.Close()
		return err
	}
	pr := &popoverProc{
		cmd:  cmd,
		in:   in,
		pid:  cmd.Process.Pid,
		ch:   make(chan string, popoverQueueSize),
		stop: make(chan struct{}),
	}
	p.proc = pr

	outDone := make(chan struct{})
	go func() {
		defer close(outDone)
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) == "fallback" {
				app.Logf("окно в трее не загрузилось, открываю панель")
				p.triggerFallback()
			}
		}
	}()

	go p.writeLoop(pr)

	go func() {
		<-outDone
		err := cmd.Wait()
		p.mu.Lock()
		wasActive := p.proc == pr
		if wasActive {
			p.proc = nil
			p.fails = append(p.fails, time.Now())
		}
		p.mu.Unlock()
		pr.close()
		if wasActive {
			app.Logf("окно в трее закрылось: %v", err)
		}
	}()
	return nil
}

func (p *popover) writeLoop(pr *popoverProc) {
	for {
		select {
		case <-pr.stop:
			return
		case c := <-pr.ch:
			if !p.writeLine(pr, c) {
				if c == "toggle" || c == "show" {
					p.triggerFallback()
				}
				return
			}
		}
	}
}

func (p *popover) writeLine(pr *popoverProc, c string) bool {
	timeout := p.writeTimeout
	if timeout <= 0 {
		timeout = popoverWriteTimeout
	}
	done := make(chan error, 1)
	go func() {
		_, err := io.WriteString(pr.in, c+"\n")
		done <- err
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		if err != nil {
			p.abortProc(pr, false)
			return false
		}
		return true
	case <-timer.C:
		app.Logf("окно в трее не отвечает (таймаут записи), перезапуск")
		p.abortProc(pr, true)
		return false
	case <-pr.stop:
		return false
	}
}

func (p *popover) abortProc(pr *popoverProc, kill bool) {
	p.mu.Lock()
	if p.proc == pr {
		p.proc = nil
		p.fails = append(p.fails, time.Now())
	}
	p.mu.Unlock()
	pr.close()
	if kill && pr.cmd != nil && pr.cmd.Process != nil {
		_ = pr.cmd.Process.Kill()
	}
}

func (p *popover) triggerFallback() {
	p.mu.Lock()
	fn := p.OnFallback
	p.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// broken: the window keeps dying, so clicks fall back to the full panel.
func (p *popover) broken() bool {
	n := 0
	for _, t := range p.fails {
		if time.Since(t) < 10*time.Minute {
			n++
		}
	}
	return n >= 3
}

// send passes a command ("toggle", "show", "hide"), starting the window if needed.
// It never blocks on a stuck pipe: false means the caller should open the full panel.
func (p *popover) send(cmd string) bool {
	p.mu.Lock()
	if p.proc == nil {
		if p.broken() || p.startLocked() != nil {
			p.mu.Unlock()
			return false
		}
	}
	pr := p.proc
	p.mu.Unlock()

	if cmd == "" {
		return true
	}
	letForeground(pr.pid)
	select {
	case <-pr.stop:
		return false
	default:
	}
	select {
	case pr.ch <- cmd:
		return true
	case <-pr.stop:
		return false
	default:
		p.abortProc(pr, true)
		return false
	}
}

func (p *popover) stop() {
	p.mu.Lock()
	pr := p.proc
	p.proc = nil
	p.mu.Unlock()
	if pr != nil {
		pr.close() // the window exits when its stdin closes
	}
}
