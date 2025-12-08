package protocol

// Types de messages (0–255)
const (
	Ping         = 0
	Hello        = 1
	RootRequest  = 2
	DatumRequest = 3
	NatRequest   = 4

	Ok         = 128
	HelloReply = 130
	RootReply  = 131
	Datum      = 132
	NoDatum    = 133
)

// Message représente la structure générique
type Message struct {
	ID        uint32
	Type      uint8
	Body      []byte
	Signature []byte // 64 bytes si signé
}
