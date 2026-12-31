package sqlparse

import (
	"strings"
	"testing"
)

func TestSummarizeFingerprintsWithoutRawSQL(t *testing.T) {
	got := Summarize([]byte("select * from accounts where tenant_id = 'secret-tenant' and id = 123"), false)
	if got == nil {
		t.Fatal("Summarize() = nil")
	}
	if got.Operation != "SELECT" {
		t.Fatalf("Operation = %q, want SELECT", got.Operation)
	}
	if !strings.HasPrefix(got.Resource, "query:") || len(got.Fingerprint) != fingerprintHexLength {
		t.Fatalf("fingerprint/resource = %q/%q", got.Fingerprint, got.Resource)
	}
	for _, forbidden := range []string{"accounts", "tenant", "secret", "123"} {
		if strings.Contains(got.Resource, forbidden) || strings.Contains(got.Fingerprint, forbidden) {
			t.Fatalf("summary leaked %q: %+v", forbidden, got)
		}
	}
}

func TestSummarizeInfersTableMetadataWithoutChangingResource(t *testing.T) {
	tests := []struct {
		query string
		want  string
	}{
		{"SELECT * FROM app.accounts WHERE token = 'secret'", "accounts"},
		{"INSERT INTO `audit-log` VALUES ('secret')", "audit-log"},
		{"SELECT 'it''s FROM secret' /* FROM secret */ FROM `audit``log`", "audit_log..."},
		{"SELECT " + strings.Repeat("v, ", 20) + "v FROM app.items", "items"},
		{"UPDATE public.orders SET token = 'secret' WHERE id = 1", "orders"},
		{"DELETE FROM sessions WHERE token = 'secret'", "sessions"},
		{"CREATE TABLE IF NOT EXISTS app.events (id int)", "events"},
		{"CREATE INDEX idx_events_tenant ON app.events (tenant_id)", "events"},
	}
	for _, tc := range tests {
		got := Summarize([]byte(tc.query), false)
		if got == nil {
			t.Fatalf("Summarize(%q) = nil", tc.query)
		}
		if got.Table != tc.want {
			t.Fatalf("Summarize(%q).Table = %q, want %q", tc.query, got.Table, tc.want)
		}
		if !strings.HasPrefix(got.Resource, "query:") || strings.Contains(got.Resource, tc.want) {
			t.Fatalf("resource should stay fingerprint-only, got %+v", got)
		}
		if strings.Contains(got.Table, "secret") || strings.Contains(got.Resource, "secret") {
			t.Fatalf("summary leaked literal: %+v", got)
		}
	}
}

func TestSummarizeOmitsUncertainTableMetadata(t *testing.T) {
	tests := []string{
		"DROP INDEX idx_events_tenant",
		"SELECT * FROM (SELECT * FROM secret_table) t",
	}
	for _, query := range tests {
		got := Summarize([]byte(query), false)
		if got == nil {
			t.Fatalf("Summarize(%q) = nil", query)
		}
		if got.Table != "" {
			t.Fatalf("Summarize(%q).Table = %q, want empty for uncertain table", query, got.Table)
		}
	}
}

func TestSummarizeCapsTableMetadata(t *testing.T) {
	longTable := strings.Repeat("tenant_", 30)
	got := Summarize([]byte("SELECT * FROM "+longTable+" WHERE token = 'secret'"), false)
	if got == nil {
		t.Fatal("Summarize() = nil")
	}
	if !got.Truncated || !strings.HasSuffix(got.Table, "...") || len(got.Table) > maxSQLIdentifierLen+3 {
		t.Fatalf("table/truncated = %q/%v", got.Table, got.Truncated)
	}
	if strings.Contains(got.Resource, longTable) || strings.Contains(got.Table, "secret") {
		t.Fatalf("summary leaked raw query data: %+v", got)
	}
}

func TestSummarizeNormalizesLiterals(t *testing.T) {
	a := Summarize([]byte("SELECT * FROM items WHERE id = 1 AND name = 'alpha'"), false)
	b := Summarize([]byte("select * from items where id = 999 and name = 'beta'"), false)
	if a == nil || b == nil {
		t.Fatalf("Summarize() returned nil: %+v %+v", a, b)
	}
	if a.Fingerprint != b.Fingerprint {
		t.Fatalf("fingerprints differ for literal-only changes: %q vs %q", a.Fingerprint, b.Fingerprint)
	}
}

func TestSummarizeDifferentOperations(t *testing.T) {
	got := Summarize([]byte("/* warmup */\nUPDATE items SET value = 1 WHERE id = 2"), false)
	if got == nil {
		t.Fatal("Summarize() = nil")
	}
	if got.Operation != "UPDATE" {
		t.Fatalf("Operation = %q, want UPDATE", got.Operation)
	}
}

func TestSummarizeTruncated(t *testing.T) {
	got := Summarize([]byte("INSERT INTO events VALUES (1)"), true)
	if got == nil {
		t.Fatal("Summarize() = nil")
	}
	if !got.Truncated {
		t.Fatal("Truncated = false, want true")
	}
}
