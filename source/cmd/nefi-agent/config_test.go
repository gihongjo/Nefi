//go:build linux

package main

import (
	"flag"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	agentgrpc "github.com/gihongjo/nefi/internal/agent/grpc"
)

func parseConfigForTest(t *testing.T, args ...string) agentConfig {
	t.Helper()

	oldArgs := os.Args
	oldFlags := flag.CommandLine
	t.Cleanup(func() {
		os.Args = oldArgs
		flag.CommandLine = oldFlags
	})

	fs := flag.NewFlagSet("nefi-agent", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	flag.CommandLine = fs
	os.Args = append([]string{"nefi-agent"}, args...)
	return parseConfig()
}

func TestTCPTrackingOptIn(t *testing.T) {
	if parseConfigForTest(t).captureOptions().TrackTCP {
		t.Fatal("enabled TCP hooks by default")
	}
	if opts := parseConfigForTest(t, "--track-tcp").captureOptions(); !opts.TrackTCP || opts.BodyRingMiB != 0 || opts.TrackTCPRingMiB != 4 {
		t.Fatal("TCP tracking must be independent of body capture")
	}
	if opts := parseConfigForTest(t, "--track-tcp", "--track-tcp-ring-mib=8").captureOptions(); opts.Validate() != nil || opts.TrackTCPRingMiB != 8 || opts.BodyRingMiB != 0 {
		t.Fatal("explicit tracked burst configuration lost")
	}
	cfg := parseConfigForTest(t)
	for _, n := range []int{8, 0, 16} {
		cfg.trackTCP, cfg.trackTCPRingMiB = n != 8, n
		if validateAgentConfig(cfg) == nil {
			t.Fatal("accepted unverified ring setting")
		}
	}
}

func TestHTTPBodyConfig(t *testing.T) {
	if opts := parseConfigForTest(t).captureOptions(); opts.BodyRingMiB != 0 || opts.ForceInline {
		t.Fatal("default capture must not allocate the body ring")
	}
	cfg := parseConfigForTest(t, "--http-body")
	if cfg.captureOptions().BodyRingMiB != 8 {
		t.Fatal("expected 8 MiB when enabled")
	}
	for _, n := range []int{-1, 0, 3, 64} {
		cfg.httpBodyRingMiB = n
		if validateAgentConfig(cfg) == nil {
			t.Fatalf("accepted %d MiB", n)
		}
	}
	t.Setenv(unsafeLogPayloadEnv, "1")
	cfg.httpBodyRingMiB, cfg.logPayload = 8, true
	if validateAgentConfig(cfg) == nil {
		t.Fatal("accepted ambiguous capture mode")
	}
}

func TestParseConfigOperationalTuningFlags(t *testing.T) {
	cfg := parseConfigForTest(t,
		"--allowed-pid-refresh-interval=12s",
		"--grpc-uprobe-scan-interval=7s",
		"--conn-scan-interval=45s",
		"--sender-queue-size=1024",
		"--go-memory-limit-percent=65",
	)
	if cfg.allowedPIDRefreshInterval != 12*time.Second {
		t.Fatalf("allowedPIDRefreshInterval = %v, want 12s", cfg.allowedPIDRefreshInterval)
	}
	if cfg.grpcUprobeScanInterval != 7*time.Second {
		t.Fatalf("grpcUprobeScanInterval = %v, want 7s", cfg.grpcUprobeScanInterval)
	}
	if cfg.connScanInterval != 45*time.Second {
		t.Fatalf("connScanInterval = %v, want 45s", cfg.connScanInterval)
	}
	if cfg.senderQueueSize != 1024 {
		t.Fatalf("senderQueueSize = %d, want 1024", cfg.senderQueueSize)
	}
	if cfg.goMemoryLimitPercent != 65 {
		t.Fatalf("goMemoryLimitPercent = %d, want 65", cfg.goMemoryLimitPercent)
	}
}

func TestParseConfigTLSUprobeTargets(t *testing.T) {
	cfg := parseConfigForTest(t, "--tls-uprobe-targets=nefi-demo/openssl-client,payments/api")
	want := []string{"nefi-demo/openssl-client", "payments/api"}
	if len(cfg.tlsUprobeTargets) != len(want) {
		t.Fatalf("tlsUprobeTargets = %v, want %v", cfg.tlsUprobeTargets, want)
	}
	for i := range want {
		if cfg.tlsUprobeTargets[i] != want[i] {
			t.Fatalf("tlsUprobeTargets[%d] = %q, want %q", i, cfg.tlsUprobeTargets[i], want[i])
		}
	}
}

func TestValidateAgentConfigRejectsLogPayloadWithoutUnsafeEnv(t *testing.T) {
	t.Setenv(unsafeLogPayloadEnv, "")

	cfg := validAgentConfigForTest()
	cfg.logPayload = true
	err := validateAgentConfig(cfg)
	if err == nil {
		t.Fatal("validateAgentConfig() error = nil, want error")
	}
	if !strings.Contains(err.Error(), unsafeLogPayloadEnv) {
		t.Fatalf("validateAgentConfig() error = %q, want %s requirement", err, unsafeLogPayloadEnv)
	}
}

func TestValidateAgentConfigAllowsLogPayloadWithUnsafeEnv(t *testing.T) {
	t.Setenv(unsafeLogPayloadEnv, "on")

	cfg := validAgentConfigForTest()
	cfg.logPayload = true
	if err := validateAgentConfig(cfg); err != nil {
		t.Fatalf("validateAgentConfig() error = %v, want nil", err)
	}
}

func validAgentConfigForTest() agentConfig {
	return agentConfig{
		trackTCPRingMiB:           4,
		allowedPIDRefreshInterval: defaultAllowedPIDRefreshInterval,
		grpcUprobeScanInterval:    defaultGRPCUprobeScanInterval,
		connScanInterval:          defaultConnScanInterval,
		senderQueueSize:           agentgrpc.DefaultQueueSize,
		goMemoryLimitPercent:      defaultGoMemoryLimitPercent,
	}
}

func TestValidateAgentConfigRejectsInvalidOperationalTuning(t *testing.T) {
	valid := validAgentConfigForTest()

	tests := []struct {
		name   string
		mutate func(*agentConfig)
	}{
		{
			name: "allowed PID refresh interval",
			mutate: func(cfg *agentConfig) {
				cfg.allowedPIDRefreshInterval = 0
			},
		},
		{
			name: "gRPC uprobe scan interval",
			mutate: func(cfg *agentConfig) {
				cfg.grpcUprobeScanInterval = 0
			},
		},
		{
			name: "connection scan interval",
			mutate: func(cfg *agentConfig) {
				cfg.connScanInterval = 0
			},
		},
		{
			name: "sender queue size",
			mutate: func(cfg *agentConfig) {
				cfg.senderQueueSize = 0
			},
		},
		{
			name: "Go memory limit percent negative",
			mutate: func(cfg *agentConfig) {
				cfg.goMemoryLimitPercent = -1
			},
		},
		{
			name: "Go memory limit percent too high",
			mutate: func(cfg *agentConfig) {
				cfg.goMemoryLimitPercent = 91
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := valid
			tt.mutate(&cfg)
			if err := validateAgentConfig(cfg); err == nil {
				t.Fatalf("validateAgentConfig() error = nil, want error")
			}
		})
	}
}
