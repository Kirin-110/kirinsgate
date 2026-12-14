// Package window shows the Kirins;Gate panel in its own window.
//
// The panel is a page served by the running Kirins;Gate on 127.0.0.1; this package
// only puts it in a window. It runs as a separate process (`kirinsgate panel`)
// because on macOS both the menu bar icon and a web view want the main thread.
package window

const (
	Width  = 1000
	Height = 720
)
