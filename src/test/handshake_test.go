package test

import (
	"projet_protocole/src/main/crypto"
	"projet_protocole/src/main/protocol"
	"testing"
)

func TestHelloMessage(t *testing.T) {
	priv, _ := crypto.GenerateKey()
	msg, err := protocol.NewHello(1, "peer1", priv)
	if err != nil {
		t.Fatalf("cannot create hello")
	}

	if msg.Type != protocol.Hello {
		t.Fatalf("wrong message type")
	}

	if len(msg.Signature) != 64 {
		t.Fatalf("signature missing")
	}
}
