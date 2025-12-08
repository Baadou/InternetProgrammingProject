package protocol

import (
	"crypto/ecdsa"
	"fmt"
	"projet_protocole/src/main/crypto"
)

func NewHello(id uint32, name string, priv *ecdsa.PrivateKey) (Message, error) {
	// Le corps contient 4 octets pour les extensions, suivis du nom.
	body := make([]byte, 4+len(name))
	// Pour la solution minimale, les extensions sont à 0.
	copy(body[4:], []byte(name))

	msg := Message{
		ID:   id,
		Type: Hello,
		Body: body,
	}

	// La signature couvre l'en-tête et le corps.
	dataToSign, err := GetSignableData(msg)
	if err != nil {
		return Message{}, fmt.Errorf("création des données à signer échouée: %w", err)
	}
	sig, err := crypto.Sign(priv, dataToSign)
	if err != nil {
		return Message{}, fmt.Errorf("signature du message Hello échouée: %w", err)
	}
	msg.Signature = sig
	return msg, nil
}
