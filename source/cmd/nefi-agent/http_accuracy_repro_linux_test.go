//go:build nefi_accuracy_repro

package main

import (
	"slices"
	"testing"

	"github.com/gihongjo/nefi/internal/model"
)

// This is a strict opt-in gate, like nefi_lifecycle_repro. The connection
// already has a protocol; BPF classification and transport are not tested here.
func TestReproHTTPGroundTruth(t *testing.T) {
	for _, tc := range httpTruthCases() {
		t.Run(tc.name, func(t *testing.T) {
			want, err := httpGroundTruth(tc)
			if err != nil {
				t.Fatalf("invalid fixture: %v", err)
			}
			e := newSemanticEnricher()
			var got []httpTruthPair
			var tick uint64
			for _, turn := range tc.turns {
				for direction, chunks := range [][]string{turn.requests, turn.responses} {
					for _, chunk := range chunks {
						tick++
						ev := dataEventWithPayload(model.ProtoHTTP, 100, 10, tick, []byte(chunk))
						ev.Direction = uint8(direction)
						md := e.enrich(ev, "fixture")
						if md.HTTPStatus < 200 {
							if md.LatencyNs != 0 {
								t.Errorf("event %d: latency without final response (status %d)", tick, md.HTTPStatus)
							}
							continue
						}
						if direction != 1 {
							t.Errorf("event %d: response on request side", tick)
						}
						got = append(got, httpTruthPair{md.HTTPMethod, md.HTTPPath, int(md.HTTPStatus)})
					}
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("final responses: got %v, want %v", got, want)
			}
		})
	}
}
