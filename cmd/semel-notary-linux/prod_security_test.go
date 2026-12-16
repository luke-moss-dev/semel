package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestProductionBinaryHasZeroSimulatedSymbols compiles the default production binary
// without CI simulator build tags and verifies via `go tool nm` that zero simulator
// transport or policy symbols are linked in.
func TestProductionBinaryHasZeroSimulatedSymbols(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "semel-notary-linux")

	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	env := append([]string(nil), os.Environ()...)
	env = append(env, "CGO_ENABLED=0", "GOOS=linux")
	if runtime.GOARCH == "arm64" || runtime.GOARCH == "amd64" {
		env = append(env, "GOARCH="+runtime.GOARCH)
	} else {
		env = append(env, "GOARCH=amd64")
	}
	buildCmd.Env = env
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build production Linux binary failed: %v\n%s", err, string(out))
	}

	nmCmd := exec.Command("go", "tool", "nm", binPath)
	nmOut, err := nmCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go tool nm failed: %v\n%s", err, string(nmOut))
	}

	for _, line := range strings.Split(string(nmOut), "\n") {
		if strings.Contains(strings.ToLower(line), "swtpm") {
			t.Fatalf("production binary must contain zero simulator symbols, found: %s", line)
		}
	}
}
