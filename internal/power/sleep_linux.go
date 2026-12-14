//go:build linux

package power

import (
	"context"
	"time"

	"github.com/godbus/dbus/v5"
)

// WatchSleep listens for systemd-logind PrepareForSleep signals on the system D-Bus.
// When sleeping=true arrives, callers should freeze protected apps immediately before suspend.
func WatchSleep(ctx context.Context) <-chan Event {
	ch := make(chan Event, 4)
	go func() {
		defer close(ch)
		conn, err := dbus.ConnectSystemBus()
		if err != nil {
			<-ctx.Done()
			return
		}
		defer conn.Close()

		if err := conn.AddMatchSignal(
			dbus.WithMatchObjectPath("/org/freedesktop/login1"),
			dbus.WithMatchInterface("org.freedesktop.login1.Manager"),
			dbus.WithMatchMember("PrepareForSleep"),
		); err != nil {
			<-ctx.Done()
			return
		}

		sigs := make(chan *dbus.Signal, 8)
		conn.Signal(sigs)
		defer conn.RemoveSignal(sigs)

		for {
			select {
			case <-ctx.Done():
				return
			case s, ok := <-sigs:
				if !ok {
					return
				}
				if len(s.Body) > 0 {
					if sleeping, ok := s.Body[0].(bool); ok {
						select {
						case ch <- Event{Sleeping: sleeping}:
						default:
						}
					}
				}
			}
		}
	}()
	return ch
}

// IdleDuration returns how long the user session has been idle (via logind IdleSinceHint),
// or 0 if unavailable.
func IdleDuration() time.Duration {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return 0
	}
	defer conn.Close()
	obj := conn.Object("org.freedesktop.login1", "/org/freedesktop/login1/session/auto")
	v, err := obj.GetProperty("org.freedesktop.login1.Session.IdleHint")
	if err != nil {
		return 0
	}
	idle, _ := v.Value().(bool)
	if !idle {
		return 0
	}
	sinceV, err := obj.GetProperty("org.freedesktop.login1.Session.IdleSinceHint")
	if err != nil {
		return 10 * time.Minute
	}
	usec, _ := sinceV.Value().(uint64)
	if usec == 0 {
		return 10 * time.Minute
	}
	return time.Since(time.UnixMicro(int64(usec)))
}
