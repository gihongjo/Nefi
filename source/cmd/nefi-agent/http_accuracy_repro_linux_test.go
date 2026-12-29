package main

import (
	"slices"
	"testing"

	"github.com/gihongjo/nefi/internal/model"
)

// Replay the independent oracle on admitted, contiguous TCP segments.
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
			p := model.TCPProof{Present: true, Cookie: 1}
			for _, turn := range tc.turns {
				for direction, chunks := range [][]string{turn.requests, turn.responses} {
					for _, chunk := range chunks {
						tick++
						ev := dataEventWithPayload(model.ProtoHTTP, 100, 10, tick, []byte(chunk))
						ev.Direction = uint8(direction)
						p.Bytes = ev.MsgSize
						md := e.enrichCapture(ev, "fixture", p)
						p.Position[direction] += uint64(p.Bytes)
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
						for _, v := range md.Additional {
							got = append(got, httpTruthPair{v.Operation, v.Resource, int(v.StatusCode)})
						}
					}
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("final responses: got %v, want %v", got, want)
			}
		})
	}
}
