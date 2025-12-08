package test

import (
	"projet_protocole/src/main/crypto"
	"testing"
)

func TestSignature(t *testing.T) {
	priv, _ := crypto.GenerateKey()
	pub := &priv.PublicKey

	data := []byte("test data")

	sig, err := crypto.Sign(priv, data)
	if err != nil {
		t.Fatalf("sign error")
	}

	if !crypto.Verify(pub, data, sig) {
		t.Fatalf("signature invalid")
	}
}
