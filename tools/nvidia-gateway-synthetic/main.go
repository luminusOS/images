package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/moby/buildkit/client"
	"github.com/moby/buildkit/client/llb"
	"github.com/moby/buildkit/exporter/containerimage/exptypes"
	gateway "github.com/moby/buildkit/frontend/gateway/client"
	gatewaypb "github.com/moby/buildkit/frontend/gateway/pb"
)

func measure(data []byte, expected [32]byte) bool {
	return sha256.Sum256(data) == expected
}

func run(ctx context.Context, address, output, mode string) (err error) {
	if mode != "accept" && mode != "swap" && mode != "reject" {
		return fmt.Errorf("invalid mode %q", mode)
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return fmt.Errorf("generate nonce: %w", err)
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
			file.Close()
			os.Remove(output)
		}
	}()
	_, err = c.Build(ctx, client.SolveOpt{
		Exports: []client.ExportEntry{{Type: client.ExporterOCI, Output: func(map[string]string) (io.WriteCloser, error) {
			return file, nil
		}}},
	}, "luminus-synthetic", buildCallback(nonce[:], mode, os.Stderr), nil)
	if err != nil {
		return fmt.Errorf("build: %w", err)
	}
	return nil
}

func buildCallback(nonce []byte, mode string, log io.Writer) gateway.BuildFunc {
	return func(ctx context.Context, gw gateway.Client) (*gateway.Result, error) {
		expected := sha256.Sum256(nonce)
		if mode == "reject" {
			expected[0] ^= 1
		}
		caps := gw.BuildOpts().Caps
		if err := caps.Supports(gatewaypb.CapReturnResult); err != nil {
			return nil, fmt.Errorf("gateway return result capability required: %w", err)
		}
		res, err := solve(ctx, gw, nonce)
		if err != nil {
			return nil, err
		}
		ref, err := res.SingleRef()
		if err != nil || ref == nil {
			return nil, fmt.Errorf("single reference required: %v", err)
		}
		data, err := ref.ReadFile(ctx, gateway.ReadRequest{Filename: "/nonce"})
		if err != nil {
			return nil, fmt.Errorf("read nonce: %w", err)
		}
		if !measure(data, expected) {
			return nil, errors.New("nonce measurement mismatch")
		}
		fmt.Fprintf(log, "measured sha256:%s\n", hex.EncodeToString(expected[:]))
		if mode == "swap" {
			other := append([]byte(nil), nonce...)
			other[0] ^= 1
			res, err = solve(ctx, gw, other)
			if err != nil {
				return nil, fmt.Errorf("solve replacement snapshot: %w", err)
			}
		}
		res.AddMeta(exptypes.ExporterImageConfigKey, []byte(`{"architecture":"amd64","os":"linux","config":{}}`))
		return res, nil
	}
}

func solve(ctx context.Context, gw gateway.Client, nonce []byte) (*gateway.Result, error) {
	def, err := llb.Scratch().File(llb.Mkfile("/nonce", 0600, nonce)).Marshal(ctx)
	if err != nil {
		return nil, fmt.Errorf("marshal definition: %w", err)
	}
	res, err := gw.Solve(ctx, gateway.SolveRequest{Definition: def.ToPB(), Evaluate: true})
	if err != nil {
		return nil, fmt.Errorf("solve snapshot: %w", err)
	}
	return res, nil
}

func main() {
	address := flag.String("addr", "", "BuildKit address")
	output := flag.String("output", "", "new OCI archive path")
	mode := flag.String("mode", "accept", "accept, swap, or reject")
	scenario := flag.String("scenario", "scratch", "scratch or dockerfile")
	fixture := flag.String("fixture", "", "Dockerfile fixture directory")
	flag.Parse()
	if *address == "" || *output == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "addr and output are required")
		os.Exit(2)
	}
	var err error
	switch *scenario {
	case "scratch":
		err = run(context.Background(), *address, *output, *mode)
	case "dockerfile":
		if *fixture == "" {
			fmt.Fprintln(os.Stderr, "fixture is required")
			os.Exit(2)
		}
		err = runDockerfile(context.Background(), *address, *output, *fixture, *mode)
	default:
		fmt.Fprintln(os.Stderr, "invalid scenario")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
