package transport

import (
	"net"
	"projet_protocole/src/main/protocol"
)

type UDPTransport struct {
	Conn *net.UDPConn
}

func NewUDPTransport(port int) (*UDPTransport, error) {
	addr := net.UDPAddr{Port: port, IP: net.IPv4zero}
	conn, err := net.ListenUDP("udp", &addr)
	if err != nil {
		return nil, err
	}
	return &UDPTransport{Conn: conn}, nil
}

func (t *UDPTransport) Send(addr *net.UDPAddr, msg protocol.Message) error {
	data, err := protocol.Encode(msg)
	if err != nil {
		return err
	}
	_, err = t.Conn.WriteToUDP(data, addr)
	return err
}

func (t *UDPTransport) Receive() (protocol.Message, *net.UDPAddr, error) {
	buf := make([]byte, 2048)
	n, addr, err := t.Conn.ReadFromUDP(buf)
	if err != nil {
		return protocol.Message{}, nil, err
	}
	msg, err := protocol.Decode(buf[:n])
	return msg, addr, err
}
