package protocol

import (
	"bytes"
	"testing"
)

// TestSYNACKAcceptedRoundtrip verifies the Accepted status is
// a valid SYNACK payload and values beyond it stay invalid.
func TestSYNACKAcceptedRoundtrip(t *testing.T) {
	frame, err := NewSYNACK(7, SYNACKStatusAccepted)
	if err != nil {
		t.Fatalf("build SYNACK: %v", err)
	}
	status, err := ParseSYNACK(frame)
	if err != nil {
		t.Fatalf("parse SYNACK: %v", err)
	}
	if status != SYNACKStatusAccepted {
		t.Fatalf("status = %d, want %d", status, SYNACKStatusAccepted)
	}

	if _, err := NewSYNACK(7, SYNACKStatusAccepted+1); err == nil {
		t.Fatal("status above Accepted must be rejected")
	}
}

// TestStreamConnectedFrame verifies the CONNECTED frame's
// shape, validation, and identity-codec round trip.
func TestStreamConnectedFrame(t *testing.T) {
	if !CmdStreamConnected.IsValid() {
		t.Fatal("CmdStreamConnected must be a valid command")
	}
	if !CmdStreamConnected.IsStreamCommand() || !CmdStreamConnected.RequiresStreamID() {
		t.Fatal("CmdStreamConnected must be a stream command requiring a stream ID")
	}

	frame, err := NewStreamConnected(9)
	if err != nil {
		t.Fatalf("build CONNECTED: %v", err)
	}
	if err := ParseStreamConnected(frame); err != nil {
		t.Fatalf("parse CONNECTED: %v", err)
	}
	if err := frame.Validate(1 << 20); err != nil {
		t.Fatalf("validate CONNECTED: %v", err)
	}

	bad := &Frame{Command: CmdStreamConnected, StreamID: 9, Payload: []byte{0}}
	if err := ParseStreamConnected(bad); err == nil {
		t.Fatal("CONNECTED with a payload must be rejected")
	}
	if _, err := NewStreamConnected(ControlStreamID); err == nil {
		t.Fatal("CONNECTED for the control stream must be rejected")
	}

	var buf bytes.Buffer
	if err := WriteFrame(&buf, frame, 1<<20); err != nil {
		t.Fatalf("write CONNECTED: %v", err)
	}
	back, err := ReadFrame(&buf, 1<<20)
	if err != nil {
		t.Fatalf("read CONNECTED: %v", err)
	}
	if back.Command != CmdStreamConnected || back.StreamID != 9 {
		t.Fatalf("round trip = (%s, %d), want (CONNECTED, 9)", back.Command, back.StreamID)
	}
}
