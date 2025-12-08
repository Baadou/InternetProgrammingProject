package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
)

// Encode sérialise un message selon le format du protocole
func Encode(msg Message) ([]byte, error) {
	buf := new(bytes.Buffer)

	binary.Write(buf, binary.BigEndian, msg.ID)
	buf.WriteByte(msg.Type)

	length := uint16(len(msg.Body))
	binary.Write(buf, binary.BigEndian, length)

	buf.Write(msg.Body)

	if len(msg.Signature) > 0 {
		buf.Write(msg.Signature)
	}

	return buf.Bytes(), nil
}

// Decode désérialise un message
func Decode(data []byte) (Message, error) {
	if len(data) < 7 {
		return Message{}, errors.New("packet too small")
	}

	msg := Message{}
	msg.ID = binary.BigEndian.Uint32(data[0:4])
	msg.Type = data[4]
	length := binary.BigEndian.Uint16(data[5:7])

	bodyEnd := 7 + length
	if int(bodyEnd) > len(data) {
		return Message{}, errors.New("invalid body length")
	}

	msg.Body = data[7:bodyEnd]

	// Signature: tout ce qui suit (optionnel)
	if int(bodyEnd) < len(data) {
		msg.Signature = data[bodyEnd:]
	}

	return msg, nil
}

// GetSignableData sérialise un message pour la signature, en omettant le champ signature lui-même.
// La signature couvre l'ID, le Type, la Longueur et le Corps.
func GetSignableData(msg Message) ([]byte, error) {
	buf := new(bytes.Buffer)

	binary.Write(buf, binary.BigEndian, msg.ID)
	buf.WriteByte(msg.Type)
	length := uint16(len(msg.Body))
	binary.Write(buf, binary.BigEndian, length)
	buf.Write(msg.Body)

	return buf.Bytes(), nil
}
