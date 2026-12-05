package main

import (
	"context"
	"errors"
	"io"
	"reflect"
	"testing"

	gateway "github.com/moby/buildkit/frontend/gateway/client"
	gatewaypb "github.com/moby/buildkit/frontend/gateway/pb"
	"github.com/moby/buildkit/util/apicaps"
)

type dockerfileGateway struct {
	gateway.Client
	results  []*gateway.Result
	requests []gateway.SolveRequest
	enabled  bool
}

func TestBuildCleanupErrorsAreJoined(t *testing.T) {
	buildErr := errors.New("build failed")
	closeErr := errors.New("close failed")
	removeErr := errors.New("remove failed")
	for _, tc := range []struct {
		name      string
		closeErr  error
		removeErr error
	}{
		{name: "close", closeErr: closeErr},
		{name: "remove", removeErr: removeErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := cleanupDockerfileOutput(buildErr, func() error { return tc.closeErr }, func() error { return tc.removeErr })
			for _, want := range []error{buildErr, tc.closeErr, tc.removeErr} {
				if want != nil && !errors.Is(err, want) {
					t.Fatalf("error %v does not preserve %v", err, want)
				}
			}
		})
	}
}

func (g *dockerfileGateway) BuildOpts() gateway.BuildOpts {
	var caps []*apicaps.PBCap
	if g.enabled {
		caps = []*apicaps.PBCap{{ID: string(gatewaypb.CapReturnResult), Enabled: true}}
	}
	return gateway.BuildOpts{Caps: gatewaypb.Caps.CapSet(caps)}
}

func (g *dockerfileGateway) Solve(_ context.Context, request gateway.SolveRequest) (*gateway.Result, error) {
	g.requests = append(g.requests, request)
	if len(g.requests) > len(g.results) {
		return nil, errors.New("unexpected solve")
	}
	return g.results[len(g.requests)-1], nil
}

func TestDockerfileResultIdentityAndMetadata(t *testing.T) {
	for _, mode := range []string{"accept", "swap", "reject"} {
		t.Run(mode, func(t *testing.T) {
			firstRef := &fakeReference{data: []byte("original\n")}
			secondRef := &fakeReference{data: []byte("replacement\n")}
			first, second := resultFor(firstRef), resultFor(secondRef)
			first.AddMeta("containerimage.config", []byte("original config"))
			first.AddMeta("unrelated", []byte("keep"))
			second.AddMeta("containerimage.config", []byte("replacement config"))
			before := map[string][]byte{"containerimage.config": []byte("original config"), "unrelated": []byte("keep")}
			gw := &dockerfileGateway{enabled: true, results: []*gateway.Result{first, second}}
			got, err := dockerfileCallback(mode, io.Discard)(context.Background(), gw)
			if mode == "reject" {
				if err == nil || err.Error() != "nonce measurement mismatch" || got != nil {
					t.Fatalf("reject got %p, %v", got, err)
				}
			} else {
				want := first
				if mode == "swap" {
					want = second
				}
				if err != nil || got != want {
					t.Fatalf("got %p, %v; want %p", got, err, want)
				}
			}
			if !reflect.DeepEqual(first.Metadata, before) || firstRef.reads != 1 || secondRef.reads != 0 {
				t.Fatal("measurement changed metadata or reference")
			}
			for _, request := range gw.requests {
				if request.Frontend != "dockerfile.v0" || request.FrontendOpt["filename"] != "Containerfile" {
					t.Fatalf("unexpected request: %#v", request)
				}
			}
			if (mode == "swap") != (len(gw.requests) == 2) {
				t.Fatalf("wrong solve count: %d", len(gw.requests))
			}
		})
	}
}

func TestDockerfileMissingCapabilityFailsBeforeSolve(t *testing.T) {
	gw := &dockerfileGateway{}
	if _, err := dockerfileCallback("accept", io.Discard)(context.Background(), gw); err == nil || len(gw.requests) != 0 {
		t.Fatal("missing capability must stop before solve")
	}
}

func TestDockerfileRejectsMissingOrAmbiguousReference(t *testing.T) {
	ambiguous := gateway.NewResult()
	ambiguous.AddRef("linux/amd64", &fakeReference{data: []byte("original\n")})
	ambiguous.AddRef("linux/arm64", &fakeReference{data: []byte("original\n")})
	mixed := resultFor(&fakeReference{data: []byte("original\n")})
	mixed.AddRef("linux/amd64", &fakeReference{data: []byte("replacement\n")})
	for _, result := range []*gateway.Result{nil, gateway.NewResult(), ambiguous, mixed} {
		gw := &dockerfileGateway{enabled: true, results: []*gateway.Result{result}}
		if got, err := dockerfileCallback("accept", io.Discard)(context.Background(), gw); err == nil || got != nil {
			t.Fatalf("accepted invalid result: %v", err)
		}
	}
}
