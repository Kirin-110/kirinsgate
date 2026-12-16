package window

import (
	"slices"
	"testing"
)

func TestEdgeArgsIncludesNoProxyServer(t *testing.T) {
	args := edgeArgs("http://127.0.0.1:12345/?t=tok", `C:\Users\test\AppData\Local\KirinsGate\panel-profile`)
	if !slices.Contains(args, "--no-proxy-server") {
		t.Fatalf("edgeArgs missing --no-proxy-server: %v", args)
	}
	if !slices.Contains(args, "--app=http://127.0.0.1:12345/?t=tok") {
		t.Fatalf("edgeArgs missing --app URL: %v", args)
	}
}
