package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"math/big"
)

// --- FONCTIONS CRYPTO (Annexe A.1) ---

func generatePrivateKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func encodePublicKey(key *ecdsa.PublicKey) []byte {
	formatted := make([]byte, 64)
	key.X.FillBytes(formatted[:32])
	key.Y.FillBytes(formatted[32:])
	return formatted
}

func decodePublicKey(data []byte) *ecdsa.PublicKey {
	if len(data) != 64 {
		return nil
	}
	var x, y big.Int
	x.SetBytes(data[:32])
	y.SetBytes(data[32:])
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     &x,
		Y:     &y,
	}
}

func signMessage(data []byte, key *ecdsa.PrivateKey) ([]byte, error) {
	hashed := sha256.Sum256(data)
	r, s, err := ecdsa.Sign(rand.Reader, key, hashed[:])
	if err != nil {
		return nil, err
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return signature, nil
}

func verifySignature(data []byte, signature []byte, key *ecdsa.PublicKey) bool {
	if len(signature) != 64 {
		return false
	}
	var r, s big.Int
	r.SetBytes(signature[:32])
	s.SetBytes(signature[32:])
	hashed := sha256.Sum256(data)
	return ecdsa.Verify(key, hashed[:], &r, &s)
}
