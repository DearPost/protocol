package dearpost

import (
	"bytes"
	"testing"
	"time"
)

func TestMovePointer(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	id, err := NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := NewSigningKey()
	m, err := NewMovePointer(id, "anna@old.test", "anna@new.test", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Verify(id.Public()); err != nil {
		t.Fatal(err)
	}
	var back MovePointer
	if err := Unmarshal(MustMarshal(m), &back); err != nil || !bytes.Equal(MustMarshal(back), MustMarshal(m)) {
		t.Fatalf("does not encode to the same bytes: %v", err)
	}
	if err := back.Verify(id.Public()); err != nil {
		t.Fatal(err)
	}
	if err := m.Verify(other.Public()); err == nil {
		t.Fatal("verified with another identity key")
	}
	changed := m
	changed.To = "mallory@new.test"
	if err := changed.Verify(id.Public()); err == nil {
		t.Fatal("verified with another new address")
	}
	for _, bad := range [][2]string{
		{"anna@old.test", "anna@old.test"},
		{"Anna@old.test", "anna@new.test"},
		{"anna@old.test", "not an address"},
	} {
		if _, err := NewMovePointer(id, bad[0], bad[1], now); err == nil {
			t.Fatalf("pointer %v accepted", bad)
		}
	}
	// An error answer carries it.
	var er ErrorResponse
	if err := Unmarshal(MustMarshal(ErrorResponse{Error: ErrCodeAddressClosed, Move: &m}), &er); err != nil || er.Move == nil || er.Move.Verify(id.Public()) != nil {
		t.Fatalf("error response: %v", err)
	}
	var plain ErrorResponse
	if err := Unmarshal(MustMarshal(ErrorResponse{Error: ErrCodeUnavailable}), &plain); err != nil || plain.Move != nil {
		t.Fatalf("error response without a pointer: %v", err)
	}
}
