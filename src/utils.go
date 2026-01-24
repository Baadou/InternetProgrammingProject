package src

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// --- FONCTIONS AUXILIAIRES ---

// logDebug affiche un message seulement si le mode debug est activé
func LogDebug(format string, v ...interface{}) {
	if DebugMode {
		fmt.Printf(format, v...)
	}
}

// parseCommandLine découpe la ligne de commande en respectant les guillemets
func ParseCommandLine(input string) []string {
	var args []string
	var current strings.Builder
	inQuote := false

	for _, r := range input {
		if r == '"' {
			inQuote = !inQuote
			continue
		}
		if (r == ' ' || r == '\t') && !inQuote {
			if current.Len() > 0 {
				args = append(args, current.String())
				current.Reset()
			}
		} else {
			current.WriteRune(r)
		}
	}
	if current.Len() > 0 {
		args = append(args, current.String())
	}
	return args
}

// parseHelloNameFromBody extrait le nom du pair à partir du corps d'un message Hello ou HelloReply
func parseHelloNameFromBody(body []byte) (string, error) {
	if len(body) < 4 {
		return "", fmt.Errorf("Hello/HelloReply body trop court")
	}
	// body = Extensions(4) + Name
	nameBytes := bytes.TrimRight(body[4:], "\x00")
	return string(nameBytes), nil
}

func addrKey(a *net.UDPAddr) string {
	if a == nil || a.IP == nil {
		return ""
	}
	return net.JoinHostPort(a.IP.String(), strconv.Itoa(a.Port))
}

func RememberPeerNameForAddr(addr *net.UDPAddr, name string) {
	k := addrKey(addr)
	if k == "" {
		return
	}
	addrToPeerMutex.Lock()
	addrToPeerName[k] = name
	addrToPeerMutex.Unlock()
}

// peerNameForAddr récupère le nom du pair associé à une adresse UDP
func peerNameForAddr(addr *net.UDPAddr) (string, bool) {
	k := addrKey(addr)
	if k == "" {
		return "", false
	}
	addrToPeerMutex.RLock()
	n, ok := addrToPeerName[k]
	addrToPeerMutex.RUnlock()
	return n, ok
}

// Encode une socket address au format du sujet: IPv4=6 bytes, IPv6=18 bytes
func encodeSockaddr(a *net.UDPAddr) ([]byte, error) {
	if a == nil || a.IP == nil {
		return nil, fmt.Errorf("adresse UDP invalide")
	}
	if ip4 := a.IP.To4(); ip4 != nil {
		b := make([]byte, 6)
		copy(b[0:4], ip4)
		binary.BigEndian.PutUint16(b[4:6], uint16(a.Port))
		return b, nil
	}
	ip16 := a.IP.To16()
	if ip16 == nil {
		return nil, fmt.Errorf("IP invalide")
	}
	b := make([]byte, 18)
	copy(b[0:16], ip16)
	binary.BigEndian.PutUint16(b[16:18], uint16(a.Port))
	return b, nil
}
