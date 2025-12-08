package test

import (
	"projet_protocole/src/main/protocol"
	"testing"
)

func TestEncodeDecode(t *testing.T) {
	msg := protocol.Message{
		ID:   42,
		Type: protocol.Ping,
		Body: []byte("hello"),
	}

	data, err := protocol.Encode(msg)
	if err != nil {
		t.Fatalf("encode error: %v", err)
	}

	decoded, err := protocol.Decode(data)
	if err != nil {
		t.Fatalf("decode error: %v", err)
	}

	if decoded.ID != msg.ID || decoded.Type != msg.Type {
		t.Fatalf("mismatch")
	}
}
