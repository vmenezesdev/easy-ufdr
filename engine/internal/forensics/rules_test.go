package forensics

import (
	"testing"
	"time"
)

func TestParseTimezone(t *testing.T) {
	cases := []struct {
		in      string
		wantOff int
		wantErr bool
	}{
		{"Z", 0, false},
		{"UTC", 0, false},
		{"GMT", 0, false},
		{"UTC-3", -3 * 3600, false},
		{"UTC+02:00", 2 * 3600, false},
		{"-03:00", -3 * 3600, false},
		{"-0300", -3 * 3600, false},
		{"+5:30", 5*3600 + 30*60, false},
		{"UTC-4", -4 * 3600, false},
		{"INVALID", 0, true},
		{"UTC+25", 0, true},
	}
	for _, tc := range cases {
		loc, _, err := ParseTimezone(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseTimezone(%q) expected error, got nil", tc.in)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseTimezone(%q) unexpected error: %v", tc.in, err)
			continue
		}
		_, gotOff := time.Date(2025, 6, 1, 0, 0, 0, 0, loc).Zone()
		if gotOff != tc.wantOff {
			t.Errorf("ParseTimezone(%q) offset=%d, want %d", tc.in, gotOff, tc.wantOff)
		}
	}
}

func TestParseTimestampNaiveRespectsTZ(t *testing.T) {
	locUTC0, _, _ := ParseTimezone("UTC+0")
	locUTCm4, _, _ := ParseTimezone("UTC-4")
	locUTCm3, _, _ := ParseTimezone("UTC-3")

	ep0, iso0, ok := ParseTimestamp("2025-06-01T12:00:00", locUTC0)
	if !ok || iso0 != "2025-06-01T12:00:00Z" {
		t.Fatalf("UTC+0 failed: ok=%v iso=%s", ok, iso0)
	}

	epm4, isom4, ok := ParseTimestamp("2025-06-01T12:00:00", locUTCm4)
	if !ok || isom4 != "2025-06-01T16:00:00Z" {
		t.Fatalf("UTC-4 failed: ok=%v iso=%s", ok, isom4)
	}
	if epm4-ep0 != 4*3600 {
		t.Fatalf("expected 4h diff, got %d", epm4-ep0)
	}

	// dd/MM/yyyy HH:mm:ss naive in UTC-3 -> +3h in UTC
	_, isoBR, ok := ParseTimestamp("01/06/2025 10:30:15", locUTCm3)
	if !ok || isoBR != "2025-06-01T13:30:15Z" {
		t.Fatalf("BR naive failed: ok=%v iso=%s", ok, isoBR)
	}

	// Explicit offset overrides defaultLoc
	_, isoZoned, ok := ParseTimestamp("2025-06-01T12:00:00+02:00", locUTCm4)
	if !ok || isoZoned != "2025-06-01T10:00:00Z" {
		t.Fatalf("explicit offset failed: ok=%v iso=%s", ok, isoZoned)
	}

	// Cellebrite parenthetical offset
	_, isoParen, ok := ParseTimestamp("01/06/2025 12:00:00(UTC-3)", locUTC0)
	if !ok || isoParen != "2025-06-01T15:00:00Z" {
		t.Fatalf("parenthetical offset failed: ok=%v iso=%s", ok, isoParen)
	}
}

func TestMobileDatabasesCatalog(t *testing.T) {
	if len(MobileDatabases) != 30 {
		t.Fatalf("expected exactly 30 mobile databases, got %d", len(MobileDatabases))
	}
	if desc := MatchImportantDatabase("/data/data/com.whatsapp/databases/MSGSTORE.DB"); desc == "" {
		t.Fatal("expected case-insensitive match for MSGSTORE.DB")
	}
	if desc := MatchImportantDatabase(`C:\extract\KnowledgeC.db`); desc == "" {
		t.Fatal("expected match for KnowledgeC.db")
	}
	if desc := MatchImportantDatabase("random_file.txt"); desc != "" {
		t.Fatalf("expected no match for random_file.txt, got %q", desc)
	}
}

func TestComputeResultHashDeterministic(t *testing.T) {
	c1 := map[string]int64{"Call": 10, "Chat": 5}
	c2 := map[string]int64{"Chat": 5, "Call": 10}
	h1 := ComputeResultHash("abc123", "2025-06-01T03:00:00Z", c1, 42, 3)
	h2 := ComputeResultHash("abc123", "2025-06-01T03:00:00Z", c2, 42, 3)
	if h1 != h2 || len(h1) != 64 {
		t.Fatalf("non-deterministic or invalid result hash: %s vs %s", h1, h2)
	}
}
