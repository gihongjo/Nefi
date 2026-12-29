// Package http2parse는 raw HTTP/2 payload에서 gRPC 메타데이터를 추출한다.
//
// HTTP/2 프레임 구조 (9바이트 헤더):
//
//	length[3] | type[1] | flags[1] | stream_id[4]
//
// 지원하는 프레임 타입:
//   - HEADERS (0x01): :path, :status, grpc-status 추출
//   - CONTINUATION (0x09): 분할된 HEADERS block 재조립
//   - DATA    (0x00): 크기만 기록
//
// HPACK 디코딩:
//
//	연결당 *hpack.Decoder를 외부에서 주입받아 dynamic table 상태를 유지한다.
//	디코딩 실패 시 해당 프레임만 건너뛰고 계속 진행한다.
package http2parse

import (
	"bytes"
	"encoding/binary"

	"github.com/gihongjo/nefi/internal/semantic/grpcparse"
	"golang.org/x/net/http2/hpack"
)

// http2Preface는 HTTP/2 클라이언트 연결 시작 시 전송되는 매직 바이트다.
// 이 값이 페이로드 앞에 있으면 새 연결이 시작된 것이므로 HPACK 디코더를 리셋해야 한다.
var http2Preface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

const (
	frameHeaderLen       = 9
	maxFramePayloadBytes = 16 * 1024
	maxHeaderBlockBytes  = 16 * 1024

	frameTypeData         = 0x00
	frameTypeHeaders      = 0x01
	frameTypeSettings     = 0x04
	frameTypeContinuation = 0x09

	flagEndStream  = 0x01
	flagEndHeaders = 0x04
	flagPadded     = 0x08
	flagPriority   = 0x20

	grpcStatusUnknown = grpcparse.StatusUnknown
)

type pendingHeaders struct {
	frame Frame
	block []byte
}

// StreamParser는 TLS/plaintext 호출 경계에서 분할된 HTTP/2 frame과
// CONTINUATION header block을 connection direction별로 재조립한다.
// 보류 데이터는 표준 초기 frame 크기와 metadata header 상한으로 제한한다.
type StreamParser struct {
	decoder *hpack.Decoder
	buffer  []byte
	pending *pendingHeaders
}

func NewStreamParser() *StreamParser {
	return &StreamParser{decoder: hpack.NewDecoder(4096, nil)}
}

// Reset은 frame, HPACK dynamic table, CONTINUATION 상태를 모두 폐기한다.
func (p *StreamParser) Reset() {
	if p == nil {
		return
	}
	p.decoder = hpack.NewDecoder(4096, nil)
	p.buffer = nil
	p.pending = nil
}

// Feed는 새 plaintext 조각을 추가하고 완성된 semantic header 결과만 반환한다.
// truncated는 원래 호출 길이가 캡처 상한을 초과해 중간 바이트가 유실됐음을 뜻한다.
// 두 번째 반환값은 분할 조각을 포함해 connection preface를 완성했음을 뜻한다.
func (p *StreamParser) Feed(payload []byte, truncated bool) ([]Result, bool) {
	if p == nil {
		return nil, false
	}
	if truncated {
		p.Reset()
		return nil, false
	}
	if len(payload) == 0 {
		return nil, false
	}
	if len(p.buffer)+len(payload) > frameHeaderLen+maxFramePayloadBytes {
		p.Reset()
		return nil, false
	}
	p.buffer = append(p.buffer, payload...)

	if len(p.buffer) < len(http2Preface) && bytes.HasPrefix(http2Preface, p.buffer) {
		return nil, false
	}
	sawPreface := false
	if bytes.HasPrefix(p.buffer, http2Preface) {
		sawPreface = true
		p.decoder = hpack.NewDecoder(4096, nil)
		p.pending = nil
		p.buffer = p.buffer[len(http2Preface):]
	}

	results := make([]Result, 0, 1)
	consumed := 0
	for len(p.buffer)-consumed >= frameHeaderLen {
		frameBytes := p.buffer[consumed:]
		f, ok := parseFrameHeader(frameBytes)
		if !ok {
			break
		}
		if f.Length > maxFramePayloadBytes {
			p.Reset()
			return results, sawPreface
		}
		frameEnd := frameHeaderLen + int(f.Length)
		if frameEnd > len(frameBytes) {
			break
		}

		block := frameBytes[frameHeaderLen:frameEnd]
		if p.pending != nil && f.Type != frameTypeContinuation {
			p.pending = nil
			p.decoder = hpack.NewDecoder(4096, nil)
		}
		switch f.Type {
		case frameTypeHeaders:
			headerBlock, ok := headersBlock(f, block)
			if ok {
				if f.Flags&flagEndHeaders != 0 {
					if result := parseHeadersBlock(f, headerBlock, p.decoder); result != nil {
						results = append(results, *result)
					}
				} else if len(headerBlock) <= maxHeaderBlockBytes {
					p.pending = &pendingHeaders{frame: f, block: append([]byte(nil), headerBlock...)}
				}
			}
		case frameTypeContinuation:
			if p.pending != nil && p.pending.frame.StreamID == f.StreamID &&
				len(p.pending.block)+len(block) <= maxHeaderBlockBytes {
				p.pending.block = append(p.pending.block, block...)
				if f.Flags&flagEndHeaders != 0 {
					if result := parseHeadersBlock(p.pending.frame, p.pending.block, p.decoder); result != nil {
						results = append(results, *result)
					}
					p.pending = nil
				}
			} else if p.pending != nil {
				p.pending = nil
				p.decoder = hpack.NewDecoder(4096, nil)
			}
		}
		consumed += frameEnd
	}

	if consumed == len(p.buffer) {
		p.buffer = nil
	} else if consumed > 0 {
		p.buffer = append(p.buffer[:0], p.buffer[consumed:]...)
	}
	return results, sawPreface
}

// Frame은 HTTP/2 프레임 헤더를 나타낸다.
type Frame struct {
	Length   uint32
	Type     uint8
	Flags    uint8
	StreamID uint32 // reserved bit 제거됨
}

// Result는 HTTP/2 payload 파싱 결과다.
// 하나의 payload에 여러 프레임이 있을 수 있으므로 슬라이스로 반환한다.
type Result struct {
	StreamID   uint32
	Path       string // :path pseudo-header (HEADERS 프레임)
	GRPCStatus int32  // grpc-status trailer (-1이면 미수신)
	IsRequest  bool   // direction=send + HEADERS 프레임
	IsTrailer  bool   // END_STREAM 플래그가 있는 HEADERS 프레임 (응답 완료)
}

// ExtractStreamIDs는 payload에서 HTTP/2 HEADERS 프레임의 stream ID 목록을 반환한다.
// HPACK 디코딩 없이 프레임 헤더(9바이트)만 파싱한다.
// nefi-agent에서 (pid, stream_id) → remote_ip 매핑을 구축할 때 사용한다.
func ExtractStreamIDs(payload []byte) []uint32 {
	buf := payload
	if bytes.HasPrefix(buf, http2Preface) {
		buf = buf[len(http2Preface):]
	}
	var ids []uint32
	for len(buf) >= frameHeaderLen {
		f, ok := parseFrameHeader(buf)
		if !ok {
			break
		}
		frameEnd := frameHeaderLen + int(f.Length)
		if frameEnd > len(buf) {
			break
		}
		if f.Type == frameTypeHeaders && f.StreamID > 0 {
			ids = append(ids, f.StreamID)
		}
		buf = buf[frameEnd:]
	}
	return ids
}

// Parse는 raw payload를 순회하며 HEADERS 프레임에서 gRPC 메타데이터를 추출한다.
// decoder는 연결당 하나를 유지해야 HPACK dynamic table이 올바르게 동작한다.
// 디코딩 실패 시 해당 프레임을 건너뛰고 나머지를 계속 파싱한다.
//
// hasPreface가 true이면 페이로드 앞에 HTTP/2 connection preface가 있었음을 의미한다.
// 호출자는 이 경우 HPACK 디코더를 리셋해야 한다 (새 연결이 시작됐으므로).
func Parse(payload []byte, decoder *hpack.Decoder) (results []Result, hasPreface bool) {
	buf := payload

	// HTTP/2 connection preface 감지: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" (24 bytes)
	// 클라이언트가 새 HTTP/2 연결을 시작할 때 전송한다.
	if bytes.HasPrefix(buf, http2Preface) {
		hasPreface = true
		buf = buf[len(http2Preface):]
	}

	for len(buf) >= frameHeaderLen {
		f, ok := parseFrameHeader(buf)
		if !ok {
			break
		}

		frameEnd := frameHeaderLen + int(f.Length)
		if frameEnd > len(buf) {
			break // 프레임이 잘림
		}

		if f.Type == frameTypeHeaders && f.StreamID > 0 {
			r := parseHeadersFrame(f, buf[frameHeaderLen:frameEnd], decoder)
			if r != nil {
				results = append(results, *r)
			}
		}

		buf = buf[frameEnd:]
	}

	return results, hasPreface
}

// parseFrameHeader는 9바이트 HTTP/2 프레임 헤더를 파싱한다.
func parseFrameHeader(buf []byte) (Frame, bool) {
	if len(buf) < frameHeaderLen {
		return Frame{}, false
	}
	length := uint32(buf[0])<<16 | uint32(buf[1])<<8 | uint32(buf[2])
	typ := buf[3]
	flags := buf[4]
	streamID := binary.BigEndian.Uint32(buf[5:9]) & 0x7fffffff
	return Frame{
		Length:   length,
		Type:     typ,
		Flags:    flags,
		StreamID: streamID,
	}, true
}

// parseHeadersFrame은 HEADERS 프레임 payload에서 gRPC 메타데이터를 추출한다.
func parseHeadersFrame(f Frame, payload []byte, decoder *hpack.Decoder) *Result {
	block, ok := headersBlock(f, payload)
	if !ok {
		return nil
	}
	return parseHeadersBlock(f, block, decoder)
}

func headersBlock(f Frame, payload []byte) ([]byte, bool) {
	block := payload

	// PADDED 플래그: 패드 길이 1바이트 + 패드 제거
	if f.Flags&flagPadded != 0 {
		if len(block) < 1 {
			return nil, false
		}
		padLen := int(block[0])
		block = block[1:]
		if padLen >= len(block) {
			return nil, false
		}
		block = block[:len(block)-padLen]
	}

	// PRIORITY 플래그: 5바이트 우선순위 데이터 제거
	if f.Flags&flagPriority != 0 {
		if len(block) < 5 {
			return nil, false
		}
		block = block[5:]
	}
	return block, true
}

// HeaderFragment strips padding and priority fields from a complete HEADERS
// frame. The caller owns CONTINUATION ordering and HPACK state.
func HeaderFragment(flags uint8, payload []byte) ([]byte, bool) {
	return headersBlock(Frame{Flags: flags}, payload)
}

func parseHeadersBlock(f Frame, block []byte, decoder *hpack.Decoder) *Result {
	headers, err := decoder.DecodeFull(block)
	if err != nil {
		// HPACK 디코딩 실패 — 이 프레임만 건너뜀
		return nil
	}

	r := &Result{
		StreamID:   f.StreamID,
		GRPCStatus: grpcStatusUnknown,
		IsTrailer:  f.Flags&flagEndStream != 0,
	}

	for _, hf := range headers {
		switch hf.Name {
		case ":path":
			if path := grpcparse.SanitizePath(hf.Value); path != "" {
				r.Path = path
				r.IsRequest = true
			}
		case ":status":
			// HTTP/2 :status — gRPC는 항상 200이므로 별도 처리 불필요
		case "grpc-status":
			// gRPC 상태 코드는 0~16 범위다. 그 외는 semantic metadata로 승격하지 않는다.
			if status := grpcparse.ParseStatus(hf.Value); status != grpcparse.StatusUnknown {
				r.GRPCStatus = status
			}
		}
	}

	// path도 grpc-status도 없으면 의미있는 프레임이 아님
	if r.Path == "" && r.GRPCStatus == grpcStatusUnknown {
		return nil
	}

	return r
}
