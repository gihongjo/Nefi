package main

import (
	"bytes"
	"testing"

	agentgrpc "github.com/gihongjo/nefi/internal/agent/grpc"
	"github.com/gihongjo/nefi/internal/model"
	"golang.org/x/net/http2/hpack"
)

type wireReplay struct {
	e     semanticEnricher
	proto model.Protocol
	pos   [2]uint64
	ts    uint64
}

func TestTrackedMongo(t *testing.T) {
	q := mongoSemanticOPMsgWithSequenceBeforeBody(7, 0, "insert", "orders", "private")
	q2 := mongoSemanticOPMsgWithIDs(8, 0, "find", "users", "private")
	r1 := mongoSemanticOPMsgResponse(10, 7, 0, 11000, "private")
	r2 := mongoSemanticOPMsgResponse(11, 8, 1, 0, "private")
	for i := 1; i < len(q); i++ {
		w := wireReplay{proto: model.ProtoMongo}
		w.send(0, q[:i])
		w.send(0, q[i:], q2)
		w.send(1, r2[:7])
		md := w.send(1, r2[7:], r1)
		if md.SemanticOperation != "FIND" || md.SemanticAttributes["collection"] != "users" || md.LatencyNs != 1 ||
			len(md.Additional) != 1 || md.Additional[0].Operation != "INSERT" || md.Additional[0].StatusCode != 11000 || md.Additional[0].LatencyNs != 3 {
			t.Fatalf("reverse Mongo replies at split %d: %+v", i, w.e.streams.Stats)
		}
	}
	w := wireReplay{proto: model.ProtoMongo}
	fire := bytes.Clone(q)
	fire[16] = 2
	if got := w.send(0, fire, fire); got.SemanticResult != model.SemanticResultObserved || len(got.Observations) != 1 {
		t.Fatal("unacknowledged writes lost")
	}
	w.send(0, q)
	if got := w.send(1, r1); got.SemanticResult != model.SemanticResultError {
		t.Fatal("write without reply reserved request ID")
	}
}

func TestMongoLegacyCommandVersusDocument(t *testing.T) {
	for _, ns := range []string{"db.$cmd", "db._cmd", "db.users"} {
		w := wireReplay{proto: model.ProtoMongo}
		body := append(make([]byte, 4), ns...)
		body = append(body, make([]byte, 9)...)
		body = append(body, mongoSemanticBSONStringCommand("find", "users", "db", "")...)
		w.send(0, mongoSemanticHeader(2004, 9, 0, body))
		reply := make([]byte, 20)
		reply[16] = 1
		reply = append(reply, mongoSemanticBSONStatus(0, 13, "")...)
		md := w.send(1, mongoSemanticHeader(1, 10, 9, reply))
		if md.LatencyNs != 1 || (md.SemanticResult == model.SemanticResultError) != (ns == "db.$cmd") {
			t.Fatal(ns, md)
		}
	}
}

func TestTrackedMongoInvalidatesAmbiguousReplies(t *testing.T) {
	q := mongoSemanticOPMsg("find", "users", "")
	r := mongoSemanticOPMsgResponse(3, 1, 1, 0, "")
	for _, fault := range []string{"duplicate", "same direction", "gap", "other responseTo", "moreToCome", "malformed section"} {
		w := wireReplay{proto: model.ProtoMongo}
		w.send(0, q)
		resp := bytes.Clone(r)
		dir := uint8(1)
		switch fault {
		case "duplicate":
			w.send(0, q)
		case "same direction":
			dir = 0
		case "gap":
			w.pos[0]++
		case "other responseTo":
			resp[8] = 2
		case "moreToCome":
			resp[16] = 2
		case "malformed section":
			resp[len(resp)-1] = 1
		}
		if w.send(dir, resp).SemanticResult != 0 || w.send(1, r).SemanticResult != 0 {
			t.Fatal(fault)
		}
	}
}

func TestCoalescedObservations(t *testing.T) {
	fire := kafkaSemanticProduceRequest(1, "orders")
	fire[22], fire[23] = 0, 0
	for _, tc := range []struct {
		p             model.Protocol
		first, second []byte
		op            string
	}{
		{model.ProtoNATS, []byte("PUB first 1\r\na\r\n"), []byte("PUB second 1\r\nb\r\n"), "PUBLISH"},
		{model.ProtoKafka, fire, fire, "PRODUCE"},
		{model.ProtoAMQP, amqpSemanticPublishFrame("x", "a"), amqpSemanticPublishFrame("x", "b"), "PUBLISH"},
	} {
		w := wireReplay{proto: tc.p}
		got := w.send(0, tc.first, tc.second)
		if got.SemanticResult != model.SemanticResultObserved || got.LatencyNs != 0 || len(got.Additional) != 0 ||
			len(got.Observations) != 1 || got.Observations[0].Operation != tc.op {
			t.Fatalf("%s: lost or promoted observation", tc.p)
		}
		if tc.p == model.ProtoNATS && (got.SemanticResource != "subject:first" || got.Observations[0].Resource != "subject:second") {
			t.Fatal("NATS subjects changed")
		}
	}
}

func TestNATSObservationsAroundReply(t *testing.T) {
	w := wireReplay{proto: model.ProtoNATS}
	w.send(0, []byte("PUB lookup reply 0\r\n\r\n"))
	got := w.send(1, []byte("MSG first 1 0\r\n\r\nMSG reply 2 0\r\n\r\nMSG last 1 0\r\n\r\n"))
	if got.SemanticResult != model.SemanticResultSuccess || got.LatencyNs != 1 || len(got.Additional) != 0 || len(got.Observations) != 2 ||
		got.Observations[0].Resource != "subject:first" || got.Observations[1].Resource != "subject:last" {
		t.Fatal("observations or reply lost")
	}
}

func TestTrackedNATS(t *testing.T) {
	w := wireReplay{proto: model.ProtoNATS}
	if md := w.send(1, []byte("INFO {}\r\n")); shouldSendTraceEvent(w.proto, md) {
		t.Fatal("sent handshake")
	}
	w.send(0, []byte("PUB lookup inbox.a 3\r\na"))
	w.send(0, []byte("bc\r\nPUB count inbox.b 0\r\n\r\n"))
	if md := w.send(1, []byte("HMSG inbox.a 1 16 16\r\nNATS/1.0 100\r\n\r\n\r\n")); md.SemanticResult != model.SemanticResultObserved || md.LatencyNs != 0 {
		t.Fatal("control message completed request")
	}
	w.send(1, []byte("HMSG inbox.b 2 16 16\r\nNATS/1.0 503\r\n\r\n\r"))
	got := w.send(1, []byte("\nMSG inbox.a 1 1\r\nx\r\n"))
	if got.SemanticResult != model.SemanticResultError || got.SemanticResource != "subject:count" || got.SemanticStatusCode != 503 || got.LatencyNs != 2 || len(got.Additional) != 1 || got.Additional[0].Resource != "subject:lookup" || got.Additional[0].LatencyNs != 4 {
		t.Fatal(got, w.e.streams.Stats)
	}
}

func TestTrackedNATSRejectsAmbiguousReply(t *testing.T) {
	for _, tc := range []struct {
		request, reply string
		dir            uint8
		gap            bool
	}{
		{"PUB lookup a_b 0\r\n\r\n", "MSG a/b 1 0\r\n\r\n", 1, false},
		{"PUB lookup a/b 0\r\n\r\n", "MSG a_b 1 0\r\n\r\n", 1, false},
		{"PUB lookup a 0\r\n\r\nPUB count a 0\r\n\r\n", "MSG a 1 0\r\n\r\n", 1, false},
		{"PUB lookup a 0\r\n\r\n", "MSG a 1 0\r\n\r\n", 0, false},
		{"PUB lookup a 0\r\n\r\n", "MSG a 1 0\r\n\r\n", 1, true},
	} {
		w := wireReplay{proto: model.ProtoNATS}
		w.send(0, []byte(tc.request))
		if tc.gap {
			w.pos[0]++
		}
		if md := w.send(tc.dir, []byte(tc.reply)); md.LatencyNs != 0 || md.SemanticResult == model.SemanticResultSuccess {
			t.Fatal("ambiguous NATS match")
		}
	}
}

func TestTrackedKafka(t *testing.T) {
	w := wireReplay{proto: model.ProtoKafka}
	fire := kafkaSemanticProduceRequest(1, "orders")
	fire[22], fire[23] = 0, 0 // after frame header, API, correlation ID and client name
	if w.send(0, fire).SemanticResult != model.SemanticResultObserved {
		t.Fatal("acks=0 must not await a response")
	}
	q := kafkaSemanticProduceRequest(1, "orders")
	w.send(0, q[:4])
	w.send(0, q[4:], kafkaSemanticFetchRequest(2, "events"))
	got := w.send(1, kafkaSemanticFetchResponse(2, "events", 0), kafkaSemanticProduceResponse(1, "orders", 6))
	if got.SemanticOperation != "FETCH" || got.LatencyNs != 1 || len(got.Additional) != 1 || got.Additional[0].StatusCode != 6 || got.Additional[0].LatencyNs != 2 {
		t.Fatal(got, w.e.streams.Stats)
	}
	w.send(0, q, q)
	if w.send(1, kafkaSemanticProduceResponse(1, "orders", 0)).SemanticResult != 0 {
		t.Fatal("duplicate ID paired")
	}
}

func TestTrackedAMQP(t *testing.T) {
	w := wireReplay{proto: model.ProtoAMQP}
	w.send(1, []byte("AMQP\x00\x00\x09\x01"))
	if md := w.send(0, amqpSemanticReturnFrame(312, "private", "x", "a")); md.SemanticResult != model.SemanticResultError || md.LatencyNs != 0 {
		t.Fatal("broker error lost")
	}
	pub := amqpSemanticPublishFrame("x", "a")
	other := amqpSemanticPublishFrame("x", "b")
	other[2] = 2
	w.send(1, amqpSemanticConfirmSelectFrame(1), amqpSemanticConfirmSelectFrame(2))
	w.send(1, pub, other, pub[:5])
	w.send(1, pub[5:])
	got := w.send(0, amqpSemanticAckFrame(1, 2, true))
	if got.SemanticOperation != "PUBLISH" || got.SemanticStatus != "ACK" || len(got.Additional) != 1 || got.Additional[0].Resource != got.SemanticResource {
		t.Fatal(got)
	}
	if got := w.send(0, amqpSemanticNackFrame(2, 1, false)); got.SemanticResult != model.SemanticResultError || got.SemanticAttributes["routing_key"] != "b" {
		t.Fatal(got)
	}
	w.send(1, pub, amqpSemanticCloseFrame(1, false, 200))
	if w.send(0, amqpSemanticAckFrame(1, 3, false)).SemanticResult != 0 {
		t.Fatal("stale channel")
	}
}

func TestTrackedGRPCMultiplex(t *testing.T) {
	headers := func(id uint32, name, val string) []byte {
		return buildSemanticHeadersFrame(id, 5, []hpack.HeaderField{{Name: name, Value: val}})
	}
	w := wireReplay{proto: model.ProtoHTTP2}
	w.send(0, http2Preface, headers(1, ":path", "/svc/a?token=x"), headers(3, ":path", "/svc/b"))
	f := headers(3, "grpc-status", "13")
	head := buildSemanticHeadersFrameFromBlock(3, 1, f[9:11])
	cont := buildSemanticHeadersFrameFromBlock(3, 4, f[11:])
	cont[3] = 9
	w.send(1, head[:3])
	w.send(1, head[3:])
	got := w.send(1, cont, headers(1, "grpc-status", "0"))
	if got.GRPCPath != "/svc/b" || got.GRPCStatus != 13 || got.LatencyNs != 1 || len(got.Additional) != 1 || got.Additional[0].GrpcStreamId != 1 || got.Additional[0].Resource != "/svc/a" {
		t.Fatalf("multiplex: %+v", got)
	}
	w.send(0, headers(5, ":path", "/svc/c"))
	w.send(1, []byte{0, 0, 4, 3, 0, 0, 0, 0, 5, 0, 0, 0, 8})
	if w.send(1, headers(5, "grpc-status", "0")).GRPCPath != "" {
		t.Fatal("reset stream paired")
	}
}

func TestHTTP2FinalStatusAndMissingTrailers(t *testing.T) {
	w := wireReplay{proto: model.ProtoHTTP2}
	request := func(id uint32, ct string) []byte {
		return buildSemanticHeadersFrame(id, 5, []hpack.HeaderField{{Name: ":method", Value: "POST"}, {Name: ":path", Value: "/v1/test?private=1"}, {Name: "content-type", Value: ct}})
	}
	status := func(id uint32) []byte {
		return buildSemanticHeadersFrame(id, 4, []hpack.HeaderField{{Name: ":status", Value: "200"}})
	}
	end := func(id byte) []byte { return []byte{0, 0, 0, 0, 1, 0, 0, 0, id} }
	w.send(0, http2Preface, request(1, "application/json"), request(3, "application/grpc"))
	if w.send(1, status(1), status(3)).HTTPStatus != 0 {
		t.Fatal("completion before DATA")
	}
	if md := w.send(1, end(3)); md.HTTPStatus != 0 || md.GRPCPath != "" {
		t.Fatal("missing gRPC status treated as success")
	}
	md := w.send(1, end(1))
	if md.HTTPMethod != "POST" || md.HTTPStatus != 200 || md.HTTPPath != "/v1/test" || md.LatencyNs != 1 {
		t.Fatal(md)
	}
}

func TestTrackedMySQL(t *testing.T) {
	p := mysqlSemanticPacketWithSeq
	w := wireReplay{proto: model.ProtoMySQL}
	w.send(0, p(0, []byte("\x16SELECT id FROM accounts")))
	if w.send(1, p(1, mysqlSemanticStmtPrepareOK(7))).SemanticResult != model.SemanticResultSuccess {
		t.Fatal("prepare")
	}
	w.send(0, p(0, mysqlSemanticStmtExecuteBody(7, "private")))
	eof := []byte{254, 0, 0, 2, 0}
	if w.send(1, p(1, []byte{1}), p(2, []byte("column")), p(3, eof), p(4, []byte{0, 0})).SemanticResult != 0 {
		t.Fatal("row treated as completion")
	}
	md := w.send(1, p(5, eof))
	if md.SemanticOperation != "SELECT" || md.LatencyNs != 1 || md.SemanticAttributes["command"] != "COM_STMT_EXECUTE" {
		t.Fatal(md)
	}
	w.send(0, p(0, mysqlSemanticStmtCloseBody(7)))
	if w.send(0, p(0, mysqlSemanticStmtExecuteBody(7, "private"))).SemanticOperation != "" {
		t.Fatal("stale execute")
	}
	w = wireReplay{proto: model.ProtoMySQL}
	w.send(0, p(0, []byte("\x03SELECT 1")))
	if w.send(1, p(2, []byte{255, 1, 0})).SemanticResult != 0 {
		t.Fatal("wrong sequence accepted")
	}
}

func (w *wireReplay) send(d uint8, b ...[]byte) agentgrpc.EventMetadata {
	w.ts++
	ev := dataEventWithPayload(w.proto, 7, 9, w.ts, bytes.Join(b, nil))
	ev.Direction = d
	p := model.TCPProof{Cookie: 11, Present: true, Position: w.pos, Bytes: ev.MsgSize}
	w.pos[d] += uint64(ev.MsgSize)
	return w.e.enrichCapture(ev, "test", p)
}

func TestTrackedPostgres(t *testing.T) {
	pg := pgSemanticMessage
	q := pg('Q', []byte("SELECT id FROM accounts\x00"))
	done := pg('C', []byte("SELECT 1\x00"))
	for i := 1; i < len(q); i++ {
		w := wireReplay{proto: model.ProtoPgSQL}
		w.send(1, q[:i])
		w.send(1, q[i:], q)
		w.send(0, done[:4])
		md := w.send(0, done[4:], pg('Z', []byte("I")), pg('E', []byte("C23505\x00\x00")))
		if md.SemanticOperation != "SELECT" || md.LatencyNs != 2 || len(md.Additional) != 1 || md.Additional[0].Status != "23505" || md.HTTPStatus != 0 {
			t.Fatalf("split %d: %+v", i, md)
		}
	}
	w := wireReplay{proto: model.ProtoPgSQL}
	w.send(0, pg('P', pgSemanticParseBody("s", "SELECT id FROM accounts")), pg('B', pgSemanticBindBody("p", "s")), pg('E', pgSemanticExecuteBody("p")), pg('S', nil))
	md := w.send(1, pg('1', nil), pg('2', nil), done)
	if len(md.Additional) != 1 || md.Additional[0].Operation != "SELECT" {
		t.Fatal(md)
	}
	w.send(0, q)
	w.pos[0]++
	if w.send(1, done).SemanticResult != 0 {
		t.Fatal("paired across loss")
	}
}
