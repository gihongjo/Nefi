package stream

import (
	"testing"

	"github.com/gihongjo/nefi/internal/model"
)

func TestPostgresSimpleQueryGroup(t *testing.T) {
	one := pg('Q', "SELECT id FROM accounts\x00")
	group := pg('Q', "SELECT id FROM accounts; UPDATE users SET n=2;\x00")
	done, ready := pg('C', "SELECT 1\x00"), pg('Z', "I")
	for _, tc := range []struct{ last, status string }{
		{pg('C', "UPDATE 1\x00"), "OK"},
		{pg('E', "C23505\x00\x00"), "23505"},
	} {
		r := replay{proto: model.ProtoPgSQL}
		r.io(0, one+group+one)
		got := r.io(1, done+ready+done)
		if !got.First.Complete || got.First.Operation != "SELECT" || len(got.More) != 0 {
			t.Fatal("lost preceding query or completed group early")
		}
		if r.io(1, tc.last+ready[:4]).First.Complete {
			t.Fatal("completed before ReadyForQuery")
		}
		got = r.io(1, ready[4:]+done+ready)
		if !got.First.Complete || got.First.Status != tc.status || got.First.Latency != 1 ||
			got.First.Operation != "QUERY" || got.First.Attributes["table"] != "" ||
			len(got.More) != 1 || got.More[0].Operation != "SELECT" || got.More[0].Latency != 3 {
			t.Fatal("group status, timing or next query shifted")
		}
	}
	r := replay{proto: model.ProtoPgSQL}
	r.io(0, pg('Q', "SELECT ';' FROM accounts\x00"))
	if got := r.io(1, done+ready).First; !got.Complete || got.Operation != "SELECT" {
		t.Fatal("quoted delimiter is not a second result")
	}
}
