package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"math/big"
)

func GenerateKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// PublicKeyToBytes formate une clé publique ECDSA en un slice de 64 octets (X, Y).
func PublicKeyToBytes(pub *ecdsa.PublicKey) ([]byte, error) {
	if pub == nil || pub.X == nil || pub.Y == nil {
		return nil, errors.New("clé publique invalide")
	}
	formatted := make([]byte, 64)
	pub.X.FillBytes(formatted[:32])
	pub.Y.FillBytes(formatted[32:])
	return formatted, nil
}

// BytesToPublicKey parse un slice de 64 octets en une clé publique ECDSA.
func BytesToPublicKey(data []byte) (*ecdsa.PublicKey, error) {
	if len(data) != 64 {
		return nil, errors.New("longueur de clé publique invalide")
	}
	var x, y big.Int
	x.SetBytes(data[:32])
	y.SetBytes(data[32:])
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     &x,
		Y:     &y,
	}, nil
}
