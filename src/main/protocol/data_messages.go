package protocol

import (
	"crypto/ecdsa"
	"fmt"
	"projet_protocole/src/main/crypto"
)

// NewHelloReply crée un message HelloReply signé.
func NewHelloReply(requestID uint32, name string, priv *ecdsa.PrivateKey) (Message, error) {
	// Format identique à Hello
	body := make([]byte, 4+len(name))
	// extensions = 0
	copy(body[4:], []byte(name))

	msg := Message{
		ID:   requestID,
		Type: HelloReply,
		Body: body,
	}
	dataToSign, err := GetSignableData(msg)
	if err != nil {
		return Message{}, fmt.Errorf("création des données à signer échouée: %w", err)
	}
	sig, err := crypto.Sign(priv, dataToSign)
	if err != nil {
		return Message{}, fmt.Errorf("signature du message HelloReply échouée: %w", err)
	}
	msg.Signature = sig
	return msg, nil
}

// NewRootReply crée un message RootReply signé.
func NewRootReply(requestID uint32, rootHash [32]byte, priv *ecdsa.PrivateKey) (Message, error) {
	msg := Message{
		ID:   requestID,
		Type: RootReply,
		Body: rootHash[:],
	}
	dataToSign, err := GetSignableData(msg)
	if err != nil {
		return Message{}, fmt.Errorf("création des données à signer échouée: %w", err)
	}
	sig, err := crypto.Sign(priv, dataToSign)
	if err != nil {
		return Message{}, fmt.Errorf("signature du message RootReply échouée: %w", err)
	}
	msg.Signature = sig
	return msg, nil
}

// NewDatum crée un message Datum (non signé).
// Le corps contient le datum (le contenu du noeud Merkle).
func NewDatum(requestID uint32, datum []byte) Message {
	return Message{
		ID:   requestID,
		Type: Datum,
		Body: datum,
	}
}

// NewNoDatum crée un message NoDatum signé.
func NewNoDatum(requestID uint32, hash [32]byte, priv *ecdsa.PrivateKey) (Message, error) {
	msg := Message{
		ID:   requestID,
		Type: NoDatum,
		Body: hash[:],
	}
	dataToSign, err := GetSignableData(msg)
	if err != nil {
		return Message{}, fmt.Errorf("création des données à signer échouée: %w", err)
	}
	sig, err := crypto.Sign(priv, dataToSign)
	if err != nil {
		return Message{}, fmt.Errorf("signature du message NoDatum échouée: %w", err)
	}
	msg.Signature = sig
	return msg, nil
}
