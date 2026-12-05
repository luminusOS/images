package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/moby/buildkit/client"
	gateway "github.com/moby/buildkit/frontend/gateway/client"
	gatewaypb "github.com/moby/buildkit/frontend/gateway/pb"
	"github.com/tonistiigi/fsutil"
)

func dockerfileCallback(mode string, log io.Writer) gateway.BuildFunc {
	return func(ctx context.Context, gw gateway.Client) (*gateway.Result, error) {
		if mode != "accept" && mode != "swap" && mode != "reject" {
			return nil, errors.New("invalid mode")
		}
		caps := gw.BuildOpts().Caps
		if err := caps.Supports(gatewaypb.CapReturnResult); err != nil {
			return nil, fmt.Errorf("gateway return result capability required: %w", err)
		}
		solve := func(input string) (*gateway.Result, error) {
			return gw.Solve(ctx, gateway.SolveRequest{
				Frontend: "dockerfile.v0",
				FrontendOpt: map[string]string{
					"filename":        "Containerfile",
					"build-arg:INPUT": input,
				},
				Evaluate: true,
			})
		}
		result, err := solve("original")
		if err != nil {
			return nil, fmt.Errorf("solve Dockerfile: %w", err)
		}
		if result == nil {
			return nil, errors.New("missing result")
		}
		// The gateway exports Refs instead of Ref when both are present.
		if result.Refs != nil {
			return nil, errors.New("mapped result is not supported")
		}
		ref, err := result.SingleRef()
		if err != nil || ref == nil {
			return nil, fmt.Errorf("single reference required: %v", err)
		}
		data, err := ref.ReadFile(ctx, gateway.ReadRequest{Filename: "/nonce"})
		if err != nil {
			return nil, fmt.Errorf("read nonce: %w", err)
		}
		expected := sha256.Sum256([]byte("original\n"))
		if mode == "reject" {
			expected[0] ^= 1
		}
		if !measure(data, expected) {
			return nil, errors.New("nonce measurement mismatch")
		}
		fmt.Fprintf(log, "measured sha256:%s\n", hex.EncodeToString(expected[:]))
		if mode == "swap" {
			return solve("replacement")
		}
		return result, nil
	}
}

func runDockerfile(ctx context.Context, address, output, fixture, mode string) (err error) {
	contextFS, err := fsutil.NewFS(fixture)
	if err != nil {
		return fmt.Errorf("open fixture: %w", err)
	}
	c, err := client.New(ctx, address)
	if err != nil {
		return fmt.Errorf("connect to BuildKit: %w", err)
	}
	defer c.Close()
	file, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("create output: %w", err)
	}
	defer func() {
		if err != nil {
			err = cleanupDockerfileOutput(err, file.Close, func() error {
				return os.Remove(output)
			})
		}
	}()
	_, err = c.Build(ctx, client.SolveOpt{
		LocalMounts: map[string]fsutil.FS{"context": contextFS, "dockerfile": contextFS},
		Exports: []client.ExportEntry{{Type: client.ExporterOCI, Output: func(map[string]string) (io.WriteCloser, error) {
			return file, nil
		}}},
	}, "luminus-synthetic-dockerfile", dockerfileCallback(mode, os.Stderr), nil)
	if err != nil {
		return fmt.Errorf("build: %w", err)
	}
	return nil
}

func cleanupDockerfileOutput(buildErr error, closeFile, removeFile func() error) error {
	return errors.Join(buildErr, closeFile(), removeFile())
}
