package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luke-moss-dev/semel/internal/clierr"
)

type recordedCmd struct {
	Name      string
	Args      []string
	StdinData []byte
}

type fakeRunner struct {
	mu      sync.Mutex
	calls   []recordedCmd
	handler func(ctx context.Context, req CmdRequest) (CmdResponse, error)
}

func (f *fakeRunner) Run(ctx context.Context, req CmdRequest) (CmdResponse, error) {
	var stdinBytes []byte
	if req.Stdin != nil {
		stdinBytes, _ = io.ReadAll(req.Stdin)
	}
	f.mu.Lock()
	f.calls = append(f.calls, recordedCmd{
		Name:      req.Name,
		Args:      append([]string(nil), req.Args...),
		StdinData: stdinBytes,
	})
	h := f.handler
	f.mu.Unlock()
	if h != nil {
		return h(ctx, req)
	}
	return CmdResponse{}, nil
}

func (f *fakeRunner) allCalls() []recordedCmd {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]recordedCmd, len(f.calls))
	copy(out, f.calls)
	return out
}

func makeFakeSnapshot(payload []byte, digest SnapshotDigest, snapErr error) *SnapshotStream {
	pr, pw := io.Pipe()
	stream, finish := NewSnapshotStream(pr)
	go func() {
		if len(payload) > 0 {
			_, _ = pw.Write(payload)
		}
		if snapErr != nil {
			finish(SnapshotDigest{}, snapErr)
			_ = pw.CloseWithError(snapErr)
			return
		}
		finish(digest, nil)
		_ = pw.Close()
	}()
	return stream
}

func TestOCIDriversProbeNetworkRunAndCleanup(t *testing.T) {
	pinnedImg := "ghcr.io/acme/ci@sha256:" + strings.Repeat("b", 64)
	probeLinux := fakeProbe{goos: "linux", goarch: "amd64"}

	for _, kind := range []RuntimeKind{RuntimeColima, RuntimeLinuxDocker, RuntimeLinuxPodman} {
		t.Run(string(kind), func(t *testing.T) {
			runner := &fakeRunner{
				handler: func(_ context.Context, req CmdRequest) (CmdResponse, error) {
					joined := strings.Join(req.Args, " ")
					if strings.Contains(joined, "info --format") {
						return CmdResponse{Stdout: "27.4.0"}, nil
					}
					if strings.Contains(joined, "network inspect") {
						return CmdResponse{ExitCode: 1, Stderr: "not found"}, nil
					}
					if strings.Contains(joined, "start --attach") && req.Stdout != nil {
						_, _ = io.WriteString(req.Stdout, "ok\n")
					}
					return CmdResponse{ExitCode: 0}, nil
				},
			}

			drv := NewOCIDriver(kind, runner, probeLinux)

			health, err := drv.Probe(context.Background())
			if err != nil || !health.Running || health.Version != "27.4.0" {
				t.Fatalf("unexpected health: %+v (err=%v)", health, err)
			}

			snap := makeFakeSnapshot([]byte("tar-bytes"), SnapshotDigest{
				TreeSHA:       strings.Repeat("1", 40),
				HashAlgorithm: HashAlgorithmGitSHA1,
				TotalBytes:    9,
				FileCount:     1,
			}, nil)

			var stdout bytes.Buffer
			res, err := drv.RunSnapshot(context.Background(), snap, ExecSpec{
				ImageDigest: pinnedImg,
				Platform:    "linux/amd64",
				Command:     []string{"sh", "-c", "echo ok"},
				Network: NetworkConfig{
					SubnetCIDR:   "10.89.0.0/24",
					InternalOnly: true,
					DNSServers:   []string{"10.89.0.2"},
				},
				Stdout: &stdout,
			})
			if err != nil {
				t.Fatalf("RunSnapshot failed: %v", err)
			}
			if res.ExitCode != 0 || res.TreeSHA != strings.Repeat("1", 40) || res.RuntimeDriver != kind {
				t.Fatalf("unexpected ExecResult: %+v", res)
			}
			if stdout.String() != "ok\n" {
				t.Fatalf("unexpected stdout: %q", stdout.String())
			}

			calls := runner.allCalls()
			var sawNetCreate, sawVolCreate, sawCreate, sawCP, sawStart, sawRm, sawVolRm bool
			for _, c := range calls {
				joined := c.Name + " " + strings.Join(c.Args, " ")
				if kind == RuntimeColima && !strings.HasPrefix(joined, "docker --context colima ") {
					t.Fatalf("expected colima context prefix on %q", joined)
				}
				if kind == RuntimeLinuxPodman && c.Name != "podman" {
					t.Fatalf("expected podman binary, got %q", c.Name)
				}
				switch {
				case strings.Contains(joined, "network create --subnet 10.89.0.0/24 --internal"):
					sawNetCreate = true
				case strings.Contains(joined, "volume create semel-ws-"):
					sawVolCreate = true
				case strings.Contains(joined, " create --name semel-run-"):
					if !strings.Contains(joined, "type=volume,source=semel-ws-") || !strings.Contains(joined, "--dns 10.89.0.2") {
						t.Fatalf("missing volume mount or DNS in create command: %q", joined)
					}
					sawCreate = true
				case strings.Contains(joined, " cp - semel-run-"):
					if string(c.StdinData) != "tar-bytes" {
						t.Fatalf("expected tar stream piped to cp, got %q", string(c.StdinData))
					}
					sawCP = true
				case strings.Contains(joined, " start --attach semel-run-"):
					sawStart = true
				case strings.Contains(joined, " rm -f semel-run-"):
					sawRm = true
				case strings.Contains(joined, " volume rm -f semel-ws-"):
					sawVolRm = true
				}
			}
			if !sawNetCreate || !sawVolCreate || !sawCreate || !sawCP || !sawStart || !sawRm || !sawVolRm {
				t.Fatalf("missing expected lifecycle calls: net=%v vol=%v create=%v cp=%v start=%v rm=%v volRm=%v",
					sawNetCreate, sawVolCreate, sawCreate, sawCP, sawStart, sawRm, sawVolRm)
			}
		})
	}
}

func TestAppleContainerDriverProbeRunTimeoutAndCleanup(t *testing.T) {
	pinnedImg := "ghcr.io/acme/ci@sha256:" + strings.Repeat("c", 64)
	probeMac := fakeProbe{goos: "darwin", goarch: "arm64", macVer: "27.2.1", rosetta: true}

	t.Run("probe_stopped_vs_running", func(t *testing.T) {
		stoppedRunner := &fakeRunner{
			handler: func(_ context.Context, _ CmdRequest) (CmdResponse, error) {
				return CmdResponse{Stdout: `{"status":"unregistered"}`}, nil
			},
		}
		drv := NewAppleContainerDriver(stoppedRunner, probeMac)
		h, err := drv.Probe(context.Background())
		if err != nil || h.Running || !strings.Contains(h.StartHint, "container system start") {
			t.Fatalf("expected stopped health with start hint, got %+v (err=%v)", h, err)
		}

		runningRunner := &fakeRunner{
			handler: func(_ context.Context, _ CmdRequest) (CmdResponse, error) {
				return CmdResponse{Stdout: `{"status":"running","server":{"version":"1.7.1"}}`}, nil
			},
		}
		drv2 := NewAppleContainerDriver(runningRunner, probeMac)
		h2, err := drv2.Probe(context.Background())
		if err != nil || !h2.Running || h2.Version != "1.7.1" || !h2.RosettaAvailable {
			t.Fatalf("expected running health v1.7.1, got %+v (err=%v)", h2, err)
		}
	})

	t.Run("timeout_kills_container_and_cleans_volume", func(t *testing.T) {
		runner := &fakeRunner{
			handler: func(ctx context.Context, req CmdRequest) (CmdResponse, error) {
				joined := strings.Join(req.Args, " ")
				if strings.Contains(joined, "--name semel-run-") {
					<-ctx.Done()
					return CmdResponse{}, ctx.Err()
				}
				return CmdResponse{ExitCode: 0}, nil
			},
		}
		drv := NewAppleContainerDriver(runner, probeMac)
		snap := makeFakeSnapshot([]byte("tar"), SnapshotDigest{
			TreeSHA:       strings.Repeat("2", 40),
			HashAlgorithm: HashAlgorithmGitSHA1,
		}, nil)

		_, err := drv.RunSnapshot(context.Background(), snap, ExecSpec{
			ImageDigest: pinnedImg,
			Platform:    "linux/amd64",
			Command:     []string{"sleep", "60"},
			Timeout:     30 * time.Millisecond,
		})
		ce, ok := clierr.As(err)
		if !ok || ce.Code != clierr.CodeSandboxExecTimeout {
			t.Fatalf("expected %s, got %+v", clierr.CodeSandboxExecTimeout, err)
		}

		var sawRosetta, sawKill, sawDelete, sawVolDelete bool
		for _, c := range runner.allCalls() {
			joined := strings.Join(c.Args, " ")
			if strings.Contains(joined, "--rosetta") {
				sawRosetta = true
			}
			if strings.HasPrefix(joined, "kill semel-run-") {
				sawKill = true
			}
			if strings.HasPrefix(joined, "delete -f semel-run-") {
				sawDelete = true
			}
			if strings.HasPrefix(joined, "volume delete semel-ws-") {
				sawVolDelete = true
			}
		}
		if !sawRosetta || !sawKill || !sawDelete || !sawVolDelete {
			t.Fatalf("expected rosetta/kill/delete/volDelete on timeout: rosetta=%v kill=%v del=%v volDel=%v",
				sawRosetta, sawKill, sawDelete, sawVolDelete)
		}
	})

	t.Run("rejects_forbidden_socket_before_invoking_runtime", func(t *testing.T) {
		runner := &fakeRunner{}
		drv := NewAppleContainerDriver(runner, probeMac)
		snap := makeFakeSnapshot(nil, SnapshotDigest{}, nil)
		_, err := drv.RunSnapshot(context.Background(), snap, ExecSpec{
			ImageDigest: pinnedImg,
			Command:     []string{"true"},
			ExtraMounts: []MountSpec{{Source: "/var/run/docker.sock", Target: "/var/run/docker.sock"}},
		})
		ce, ok := clierr.As(err)
		if !ok || ce.Code != clierr.CodeSandboxDockerSockForbidden || ce.FallbackAllowed {
			t.Fatalf("expected hard-denied %s, got %+v", clierr.CodeSandboxDockerSockForbidden, err)
		}
		if len(runner.allCalls()) != 0 {
			t.Fatalf("expected zero runtime calls when mount is forbidden, got %d", len(runner.allCalls()))
		}
	})
}

func TestExecCmdRunnerDirect(t *testing.T) {
	r := ExecCmdRunner{}

	// 1. Non-zero exit code returns (CmdResponse{ExitCode: N}, nil) with captured output.
	resp, err := r.Run(context.Background(), CmdRequest{
		Name: "sh",
		Args: []string{"-c", "echo out-msg; echo err-msg >&2; exit 7"},
	})
	if err != nil {
		t.Fatalf("expected nil error for normal non-zero exit, got %v", err)
	}
	if resp.ExitCode != 7 || resp.Stdout != "out-msg" || resp.Stderr != "err-msg" {
		t.Fatalf("unexpected captured response: %+v", resp)
	}

	// 2. Explicit Stdout/Stderr streaming writers receive output directly.
	var outBuf, errBuf bytes.Buffer
	resp, err = r.Run(context.Background(), CmdRequest{
		Name:   "sh",
		Args:   []string{"-c", "printf 'stream-out'; printf 'stream-err' >&2"},
		Stdout: &outBuf,
		Stderr: &errBuf,
	})
	if err != nil || resp.ExitCode != 0 {
		t.Fatalf("streaming run failed: resp=%+v err=%v", resp, err)
	}
	if outBuf.String() != "stream-out" || errBuf.String() != "stream-err" {
		t.Fatalf("unexpected streamed outputs: out=%q err=%q", outBuf.String(), errBuf.String())
	}

	// 3. Context timeout returns context.DeadlineExceeded.
	tctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = r.Run(tctx, CmdRequest{
		Name: "sh",
		Args: []string{"-c", "sleep 10"},
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}

	// 4. Missing binary returns an error.
	_, err = r.Run(context.Background(), CmdRequest{
		Name: "semel-definitely-nonexistent-binary-xyz",
	})
	if err == nil {
		t.Fatalf("expected error for missing binary")
	}
}

func TestValidateExecSpecWorkdirAndMountOverlap(t *testing.T) {
	pinnedImg := "ghcr.io/acme/ci@sha256:" + strings.Repeat("a", 64)
	probe := fakeProbe{goos: "linux", goarch: "amd64"}

	badSpecs := []ExecSpec{
		{ImageDigest: pinnedImg, Command: []string{"true"}, Workdir: "relative/dir"},
		{ImageDigest: pinnedImg, Command: []string{"true"}, Workdir: "/"},
		{ImageDigest: pinnedImg, Command: []string{"true"}, Workdir: "/work:dir"},
		{ImageDigest: pinnedImg, Command: []string{"true"}, Workdir: "/work,dir"},
		{ImageDigest: pinnedImg, Command: []string{"true"}, Workdir: "/workspace", ExtraMounts: []MountSpec{{Source: "/tmp/a", Target: "/"}}},
		{ImageDigest: pinnedImg, Command: []string{"true"}, Workdir: "/workspace", ExtraMounts: []MountSpec{{Source: "/tmp/a", Target: "/workspace"}}},
		{ImageDigest: pinnedImg, Command: []string{"true"}, Workdir: "/workspace", ExtraMounts: []MountSpec{{Source: "/tmp/a", Target: "/workspace/sub/file"}}},
	}

	for _, sp := range badSpecs {
		snap := makeFakeSnapshot(nil, SnapshotDigest{}, nil)
		err := validateExecSpec(snap, &sp, probe)
		_ = snap.TarStream.Close()
		ce, ok := clierr.As(err)
		if !ok || ce.Code != clierr.CodeSandboxInvalidSpec {
			t.Fatalf("expected %s for spec %+v, got %+v", clierr.CodeSandboxInvalidSpec, sp, err)
		}
	}
}

func TestAppleContainerDriverHappyPathAndConcurrentNetwork(t *testing.T) {
	pinnedImg := "ghcr.io/acme/ci@sha256:" + strings.Repeat("a", 64)
	probeMac := fakeProbe{goos: "darwin", goarch: "arm64", macVer: "27.2.1", rosetta: true}

	// Non-JSON "not running" must NOT be treated as Running: true.
	notRunningDrv := NewAppleContainerDriver(&fakeRunner{
		handler: func(_ context.Context, _ CmdRequest) (CmdResponse, error) {
			return CmdResponse{Stdout: "apiserver is not running"}, nil
		},
	}, probeMac)
	if h, err := notRunningDrv.Probe(context.Background()); err != nil || h.Running {
		t.Fatalf("expected Running=false for 'not running' fallback text, got %+v (err=%v)", h, err)
	}

	inspectCalls := 0
	runner := &fakeRunner{
		handler: func(_ context.Context, req CmdRequest) (CmdResponse, error) {
			joined := strings.Join(req.Args, " ")
			if strings.HasPrefix(joined, "network inspect ") {
				inspectCalls++
				if inspectCalls == 1 {
					return CmdResponse{ExitCode: 1, Stderr: "not found"}, nil
				}
				// Second inspect succeeds, simulating concurrent creation by another run.
				return CmdResponse{ExitCode: 0}, nil
			}
			if strings.HasPrefix(joined, "network create ") {
				return CmdResponse{ExitCode: 1, Stderr: "already exists"}, nil
			}
			if strings.Contains(joined, "--name semel-run-") && req.Stdout != nil {
				_, _ = io.WriteString(req.Stdout, "apple-ok\n")
			}
			return CmdResponse{ExitCode: 0}, nil
		},
	}

	drv := NewAppleContainerDriver(runner, probeMac)
	snap := makeFakeSnapshot([]byte("tar-payload"), SnapshotDigest{
		TreeSHA:           strings.Repeat("5", 40),
		HashAlgorithm:     HashAlgorithmGitSHA1,
		TotalBytes:        11,
		FileCount:         2,
		CaptureDurationMs: 14,
	}, nil)

	var stdout bytes.Buffer
	res, err := drv.RunSnapshot(context.Background(), snap, ExecSpec{
		ImageDigest: pinnedImg,
		Platform:    "linux/arm64",
		Command:     []string{"sh", "-c", "echo apple-ok"},
		Workdir:     "/workspace",
		Env:         map[string]string{"Z_VAR": "2", "A_VAR": "1"},
		Network: NetworkConfig{
			SubnetCIDR:   "10.89.0.0/24",
			InternalOnly: true,
			DNSServers:   []string{"10.89.0.2"},
		},
		ExtraMounts: []MountSpec{{Source: "/tmp/ca.crt", Target: "/etc/ssl/certs/ca.crt", ReadOnly: true}},
		Stdout:      &stdout,
	})
	if err != nil {
		t.Fatalf("AppleContainerDriver happy path failed: %v", err)
	}
	if res.ExitCode != 0 || res.TreeSHA != strings.Repeat("5", 40) || res.SnapshotFiles != 2 ||
		res.SnapshotBytes != 11 || res.PlatformExecuted != "linux/arm64" || res.RuntimeDriver != RuntimeAppleContainer {
		t.Fatalf("unexpected ExecResult: %+v", res)
	}
	if stdout.String() != "apple-ok\n" {
		t.Fatalf("unexpected stdout: %q", stdout.String())
	}

	var sawNetCreate, sawVol16G, sawLoader, sawLoaderDel, sawRun, sawRunDel, sawVolDel bool
	for _, c := range runner.allCalls() {
		joined := strings.Join(c.Args, " ")
		switch {
		case strings.HasPrefix(joined, "network create --subnet 10.89.0.0/24 --internal "):
			sawNetCreate = true
		case strings.HasPrefix(joined, "volume create -s 16G semel-ws-"):
			sawVol16G = true
		case strings.Contains(joined, "--name semel-load-"):
			if !strings.Contains(joined, "--user 0") {
				t.Fatalf("expected --user 0 on apple loader args, got %q", joined)
			}
			if string(c.StdinData) != "tar-payload" {
				t.Fatalf("expected tar-payload on loader stdin, got %q", string(c.StdinData))
			}
			sawLoader = true
		case strings.HasPrefix(joined, "delete -f semel-load-"):
			sawLoaderDel = true
		case strings.Contains(joined, "--name semel-run-"):
			if !strings.Contains(joined, "--network semel-net-") ||
				!strings.Contains(joined, "--dns 10.89.0.2") ||
				!strings.Contains(joined, "--mount type=bind,source=/tmp/ca.crt,target=/etc/ssl/certs/ca.crt,readonly") ||
				!strings.Contains(joined, "-e A_VAR=1 -e Z_VAR=2") {
				t.Fatalf("missing expected flags in apple run args: %q", joined)
			}
			sawRun = true
		case strings.HasPrefix(joined, "delete -f semel-run-"):
			sawRunDel = true
		case strings.HasPrefix(joined, "volume delete semel-ws-"):
			sawVolDel = true
		}
	}
	if !sawNetCreate || !sawVol16G || !sawLoader || !sawLoaderDel || !sawRun || !sawRunDel || !sawVolDel {
		t.Fatalf("missing lifecycle calls: net=%v vol=%v load=%v loadDel=%v run=%v runDel=%v volDel=%v",
			sawNetCreate, sawVol16G, sawLoader, sawLoaderDel, sawRun, sawRunDel, sawVolDel)
	}
}

func TestOCIDriverStoppedProbeHintsAndTimeoutCleanup(t *testing.T) {
	probe := fakeProbe{goos: "linux", goarch: "amd64"}
	for _, tc := range []struct {
		kind     RuntimeKind
		wantHint string
	}{
		{RuntimeColima, "colima start"},
		{RuntimeLinuxDocker, "sudo systemctl start docker"},
		{RuntimeLinuxPodman, "systemctl --user start podman.socket"},
	} {
		drv := NewOCIDriver(tc.kind, &fakeRunner{
			handler: func(_ context.Context, _ CmdRequest) (CmdResponse, error) {
				return CmdResponse{ExitCode: 1, Stderr: "connection refused"}, nil
			},
		}, probe)
		h, err := drv.Probe(context.Background())
		if err != nil || h.Running || !strings.Contains(h.StartHint, tc.wantHint) {
			t.Fatalf("%s stopped probe mismatch: %+v (err=%v)", tc.kind, h, err)
		}
	}

	// Timeout kills container and removes container + volume.
	pinnedImg := "ghcr.io/acme/ci@sha256:" + strings.Repeat("b", 64)
	runner := &fakeRunner{
		handler: func(ctx context.Context, req CmdRequest) (CmdResponse, error) {
			if strings.Contains(strings.Join(req.Args, " "), "start --attach") {
				<-ctx.Done()
				return CmdResponse{}, ctx.Err()
			}
			return CmdResponse{ExitCode: 0}, nil
		},
	}
	drv := NewOCIDriver(RuntimeLinuxDocker, runner, probe)
	snap := makeFakeSnapshot([]byte("tar"), SnapshotDigest{TreeSHA: strings.Repeat("1", 40), HashAlgorithm: HashAlgorithmGitSHA1}, nil)
	_, err := drv.RunSnapshot(context.Background(), snap, ExecSpec{
		ImageDigest: pinnedImg,
		Platform:    "linux/amd64",
		Command:     []string{"sleep", "60"},
		Timeout:     30 * time.Millisecond,
	})
	if ce, ok := clierr.As(err); !ok || ce.Code != clierr.CodeSandboxExecTimeout {
		t.Fatalf("expected %s, got %+v", clierr.CodeSandboxExecTimeout, err)
	}
	var sawKill, sawRm, sawVolRm bool
	for _, c := range runner.allCalls() {
		joined := strings.Join(c.Args, " ")
		if strings.HasPrefix(joined, "kill semel-run-") {
			sawKill = true
		}
		if strings.HasPrefix(joined, "rm -f semel-run-") {
			sawRm = true
		}
		if strings.HasPrefix(joined, "volume rm -f semel-ws-") {
			sawVolRm = true
		}
	}
	if !sawKill || !sawRm || !sawVolRm {
		t.Fatalf("expected kill/rm/volRm on OCI timeout: kill=%v rm=%v volRm=%v", sawKill, sawRm, sawVolRm)
	}
}

func TestDriverSnapshotTooLargePrecedenceAndClosedPipeNonMasking(t *testing.T) {
	pinnedImg := "ghcr.io/acme/ci@sha256:" + strings.Repeat("d", 64)
	probeMac := fakeProbe{goos: "darwin", goarch: "arm64", macVer: "27.2.1", rosetta: true}
	probeLinux := fakeProbe{goos: "linux", goarch: "amd64"}

	tooLargeErr := clierr.New(clierr.CodeSandboxSnapshotTooLarge, "too large", "raise limit")

	// 1. Mid-stream SEMEL_SANDBOX_SNAPSHOT_TOO_LARGE takes precedence over loader/cp failure.
	for _, tc := range []struct {
		name string
		drv  ContainerRuntime
	}{
		{"apple", NewAppleContainerDriver(&fakeRunner{
			handler: func(_ context.Context, req CmdRequest) (CmdResponse, error) {
				if strings.Contains(strings.Join(req.Args, " "), "--name semel-load-") {
					return CmdResponse{ExitCode: 1, Stderr: "tar: short read"}, nil
				}
				return CmdResponse{ExitCode: 0}, nil
			},
		}, probeMac)},
		{"oci", NewOCIDriver(RuntimeLinuxDocker, &fakeRunner{
			handler: func(_ context.Context, req CmdRequest) (CmdResponse, error) {
				if strings.Contains(strings.Join(req.Args, " "), "cp -") {
					return CmdResponse{ExitCode: 1, Stderr: "unexpected EOF"}, nil
				}
				return CmdResponse{ExitCode: 0}, nil
			},
		}, probeLinux)},
	} {
		t.Run(tc.name+"_too_large_wins", func(t *testing.T) {
			snap := makeFakeSnapshot([]byte("partial"), SnapshotDigest{}, tooLargeErr)
			_, err := tc.drv.RunSnapshot(context.Background(), snap, ExecSpec{
				ImageDigest: pinnedImg,
				Command:     []string{"true"},
			})
			if ce, ok := clierr.As(err); !ok || ce.Code != clierr.CodeSandboxSnapshotTooLarge {
				t.Fatalf("expected %s to win over loader/cp failure, got %+v", clierr.CodeSandboxSnapshotTooLarge, err)
			}
		})
	}

	// 2. Early loader/cp failure closes TarStream causing io.ErrClosedPipe; driver must surface
	// the real daemon-stopped / loader error rather than masking it with io.ErrClosedPipe.
	makeClosedPipeSnap := func() *SnapshotStream {
		pr, pw := io.Pipe()
		stream, finish := NewSnapshotStream(pr)
		go func() {
			_, werr := pw.Write(bytes.Repeat([]byte("a"), 128*1024))
			finish(SnapshotDigest{}, werr)
			_ = pw.CloseWithError(werr)
		}()
		return stream
	}

	appleStopped := NewAppleContainerDriver(&fakeRunner{
		handler: func(_ context.Context, req CmdRequest) (CmdResponse, error) {
			if strings.Contains(strings.Join(req.Args, " "), "--name semel-load-") {
				return CmdResponse{ExitCode: 1, Stderr: "apiserver connection interrupted"}, nil
			}
			return CmdResponse{ExitCode: 0}, nil
		},
	}, probeMac)
	if _, err := appleStopped.RunSnapshot(context.Background(), makeClosedPipeSnap(), ExecSpec{
		ImageDigest: pinnedImg,
		Command:     []string{"true"},
	}); err == nil {
		t.Fatalf("expected error on apple loader failure")
	} else if ce, ok := clierr.As(err); !ok || ce.Code != clierr.CodeRuntimeDaemonStopped {
		t.Fatalf("expected %s not masked by ErrClosedPipe, got %+v", clierr.CodeRuntimeDaemonStopped, err)
	}

	ociStopped := NewOCIDriver(RuntimeLinuxDocker, &fakeRunner{
		handler: func(_ context.Context, req CmdRequest) (CmdResponse, error) {
			if strings.Contains(strings.Join(req.Args, " "), "cp -") {
				return CmdResponse{ExitCode: 1, Stderr: "Cannot connect to the Docker daemon"}, nil
			}
			return CmdResponse{ExitCode: 0}, nil
		},
	}, probeLinux)
	if _, err := ociStopped.RunSnapshot(context.Background(), makeClosedPipeSnap(), ExecSpec{
		ImageDigest: pinnedImg,
		Command:     []string{"true"},
	}); err == nil {
		t.Fatalf("expected error on oci cp failure")
	} else if ce, ok := clierr.As(err); !ok || ce.Code != clierr.CodeRuntimeDaemonStopped {
		t.Fatalf("expected %s not masked by ErrClosedPipe, got %+v", clierr.CodeRuntimeDaemonStopped, err)
	}
}

func TestRealSnapshotAndDriverTOCTOUIsolation(t *testing.T) {
	pinnedImg := "ghcr.io/acme/ci@sha256:" + strings.Repeat("e", 64)

	for _, driverKind := range []RuntimeKind{RuntimeAppleContainer, RuntimeLinuxDocker} {
		t.Run(string(driverKind), func(t *testing.T) {
			repo := initTestRepo(t, "sha1")
			samplePath := filepath.Join(repo, "sample.txt")
			mustWriteFile(t, samplePath, "pre-edit-bytes\n", 0o644)
			gitCmd(t, repo, "add", "-A")
			gitCmd(t, repo, "commit", "-m", "init")
			expectedTree := computeExpectedGitTreeSHA(t, repo)

			extractedDir := t.TempDir()
			var seenBytes string

			// Intercept stdin directly via a dedicated custom runner so we can extract tar
			// during loader/cp and mutate host sample.txt before container start executes.
			custom := &toctouRunner{
				repoRoot:     repo,
				samplePath:   samplePath,
				extractedDir: extractedDir,
				t:            t,
				onExec: func() {
					// Mutate host working tree while container executes.
					mustWriteFile(t, samplePath, "host-mutated-mid-run\n", 0o644)
					data, err := os.ReadFile(filepath.Join(extractedDir, "sample.txt"))
					if err != nil {
						t.Errorf("read extracted workspace file: %v", err)
						return
					}
					seenBytes = string(data)
				},
			}

			var drv ContainerRuntime
			if driverKind == RuntimeAppleContainer {
				drv = NewAppleContainerDriver(custom, fakeProbe{goos: "darwin", goarch: "arm64", macVer: "27.2.1", rosetta: true})
			} else {
				drv = NewOCIDriver(RuntimeLinuxDocker, custom, fakeProbe{goos: "linux", goarch: "amd64"})
			}

			snap, err := NewGitSnapshotter().Capture(context.Background(), repo, SnapshotOptions{})
			if err != nil {
				t.Fatalf("Capture failed: %v", err)
			}
			res, err := drv.RunSnapshot(context.Background(), snap, ExecSpec{
				ImageDigest: pinnedImg,
				Command:     []string{"cat", "sample.txt"},
			})
			if err != nil {
				t.Fatalf("RunSnapshot failed: %v", err)
			}
			if seenBytes != "pre-edit-bytes\n" {
				t.Fatalf("expected container workspace to read pre-edit bytes, got %q", seenBytes)
			}
			if res.TreeSHA != expectedTree {
				t.Fatalf("expected pre-edit TreeSHA %s, got %s", expectedTree, res.TreeSHA)
			}
		})
	}
}

type toctouRunner struct {
	repoRoot     string
	samplePath   string
	extractedDir string
	t            *testing.T
	onExec       func()
}

func (r *toctouRunner) Run(_ context.Context, req CmdRequest) (CmdResponse, error) {
	joined := strings.Join(req.Args, " ")
	if strings.Contains(joined, r.repoRoot) {
		r.t.Errorf("host repo bind-mount leaked into runtime args: %s", joined)
	}
	if req.Stdin != nil {
		tr := tar.NewReader(req.Stdin)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return CmdResponse{ExitCode: 1, Stderr: err.Error()}, nil
			}
			dst := filepath.Join(r.extractedDir, filepath.FromSlash(hdr.Name))
			switch hdr.Typeflag {
			case tar.TypeDir:
				_ = os.MkdirAll(dst, 0o755)
			case tar.TypeReg:
				_ = os.MkdirAll(filepath.Dir(dst), 0o755)
				data, err := io.ReadAll(tr)
				if err != nil {
					return CmdResponse{ExitCode: 1, Stderr: err.Error()}, nil
				}
				_ = os.WriteFile(dst, data, os.FileMode(hdr.Mode))
			}
		}
	}
	if (strings.HasPrefix(joined, "run ") && strings.Contains(joined, "--name semel-run-")) || strings.Contains(joined, "start --attach") {
		if r.onExec != nil {
			r.onExec()
		}
	}
	return CmdResponse{ExitCode: 0}, nil
}

func TestLiveAppleContainerIntegration(t *testing.T) {
	if os.Getenv("SEMEL_LIVE_TEST") != "1" {
		t.Skip("set SEMEL_LIVE_TEST=1 to run live apple/container integration test")
	}
	image := os.Getenv("SEMEL_LIVE_IMAGE")
	if image == "" {
		image = "docker.io/library/alpine@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"
	}

	drv := NewAppleContainerDriver(ExecCmdRunner{}, NewHostProbe())
	h, err := drv.Probe(context.Background())
	if err != nil || !h.Running {
		t.Fatalf("apple/container daemon not running: health=%+v err=%v", h, err)
	}

	repo := initTestRepo(t, "sha1")
	mustWriteFile(t, filepath.Join(repo, "hello.txt"), "live-apple-ok\n", 0o644)
	gitCmd(t, repo, "add", "-A")
	gitCmd(t, repo, "commit", "-m", "live")
	expectedTree := computeExpectedGitTreeSHA(t, repo)

	snap, err := NewGitSnapshotter().Capture(context.Background(), repo, SnapshotOptions{})
	if err != nil {
		t.Fatalf("Capture failed: %v", err)
	}
	var stdout bytes.Buffer
	res, err := drv.RunSnapshot(context.Background(), snap, ExecSpec{
		ImageDigest: image,
		Platform:    "linux/arm64",
		Command:     []string{"cat", "hello.txt"},
		Stdout:      &stdout,
	})
	if err != nil {
		t.Fatalf("live RunSnapshot failed: %v", err)
	}
	if res.ExitCode != 0 || strings.TrimSpace(stdout.String()) != "live-apple-ok" || res.TreeSHA != expectedTree {
		t.Fatalf("unexpected live result: res=%+v stdout=%q", res, stdout.String())
	}
}
