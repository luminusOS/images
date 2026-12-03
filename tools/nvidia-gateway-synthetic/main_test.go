package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"strings"
	"testing"

	gateway "github.com/moby/buildkit/frontend/gateway/client"
	gatewaypb "github.com/moby/buildkit/frontend/gateway/pb"
	"github.com/moby/buildkit/util/apicaps"
)

type fakeReference struct {
	gateway.Reference
	data  []byte
	err   error
	reads int
}

func (r *fakeReference) ReadFile(_ context.Context, req gateway.ReadRequest) ([]byte, error) {
	r.reads++
	if req.Filename != "/nonce" {
		return nil, errors.New("wrong path")
	}
	return r.data, r.err
}

type fakeGateway struct {
	gateway.Client
	results []*gateway.Result
	calls   int
	enabled bool
	err     error
}

func (g *fakeGateway) BuildOpts() gateway.BuildOpts {
	var caps []*apicaps.PBCap
	if g.enabled {
		caps = []*apicaps.PBCap{{ID: string(gatewaypb.CapReturnResult), Enabled: true}}
	}
	return gateway.BuildOpts{Caps: gatewaypb.Caps.CapSet(caps)}
}

func (g *fakeGateway) Solve(_ context.Context, req gateway.SolveRequest) (*gateway.Result, error) {
	g.calls++
	if req.Definition == nil || !req.Evaluate {
		return nil, errors.New("invalid solve")
	}
	if g.err != nil {
		return nil, g.err
	}
	if g.calls > len(g.results) {
		return nil, errors.New("unexpected solve")
	}
	return g.results[g.calls-1], nil
}

func resultFor(ref gateway.Reference) *gateway.Result {
	r := gateway.NewResult()
	r.SetRef(ref)
	return r
}

func TestCallbackSnapshotBinding(t *testing.T) {
	nonce := []byte("original")
	for _, mode := range []string{"accept", "swap", "reject"} {
		t.Run(mode, func(t *testing.T) {
			original := &fakeReference{data: nonce}
			replacement := &fakeReference{data: []byte("replacement")}
			first, second := resultFor(original), resultFor(replacement)
			gw := &fakeGateway{enabled: true, results: []*gateway.Result{first, second}}
			got, err := buildCallback(nonce, mode, io.Discard)(context.Background(), gw)
			if mode == "reject" {
				if err == nil || err.Error() != "nonce measurement mismatch" {
					t.Fatalf("reject error = %v", err)
				}
				if gw.calls != 1 || original.reads != 1 {
					t.Fatalf("reject: solves %d reads %d", gw.calls, original.reads)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := first
			if mode == "swap" {
				want = second
			}
			if got != want || original.reads != 1 || replacement.reads != 0 {
				t.Fatalf("wrong result or measurement: got=%p want=%p original reads=%d replacement reads=%d", got, want, original.reads, replacement.reads)
			}
		})
	}
}

func TestCallbackErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		gw   *fakeGateway
	}{
		{"missing capability", &fakeGateway{}},
		{"solve error", &fakeGateway{enabled: true, err: errors.New("solve failed")}},
		{"missing reference", &fakeGateway{enabled: true, results: []*gateway.Result{gateway.NewResult()}}},
		{"read error", &fakeGateway{enabled: true, results: []*gateway.Result{resultFor(&fakeReference{err: errors.New("read failed")})}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildCallback([]byte("original"), "accept", io.Discard)(context.Background(), tc.gw); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestMissingReturnCapabilityStopsBeforeSolve(t *testing.T) {
	gw := &fakeGateway{}
	_, err := buildCallback([]byte("original"), "accept", io.Discard)(context.Background(), gw)
	if err == nil || !strings.Contains(err.Error(), "gateway return result capability required") {
		t.Fatalf("unexpected error: %v", err)
	}
	if gw.calls != 0 {
		t.Fatalf("Solve calls = %d, want 0", gw.calls)
	}
}

func TestMeasure(t *testing.T) {
	expected := sha256.Sum256([]byte("nonce-one"))
	for _, tc := range []struct {
		name string
		data string
		want bool
	}{
		{"matching snapshot", "nonce-one", true},
		{"different snapshot", "nonce-two", false},
		{"empty", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := measure([]byte(tc.data), expected); got != tc.want {
				t.Fatalf("measure() = %v, want %v", got, tc.want)
			}
		})
	}
}
