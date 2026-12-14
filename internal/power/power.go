package power

// Event represents a system suspend/resume transition.
type Event struct {
	Sleeping bool // true right before sleep/suspend, false on wake
}
