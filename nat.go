package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// --- Nat traversal ---

func addrKey(a *net.UDPAddr) string {
	if a == nil || a.IP == nil {
		return ""
	}
	return net.JoinHostPort(a.IP.String(), strconv.Itoa(a.Port))
}

func rememberPeerNameForAddr(addr *net.UDPAddr, name string) {
	k := addrKey(addr)
	if k == "" {
		return
	}
	addrToPeerMutex.Lock()
	addrToPeerName[k] = name
	addrToPeerMutex.Unlock()
}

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

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	// tes erreurs de timeout sont fmt.Errorf("timeout")
	return strings.Contains(err.Error(), "timeout")
}

// Envoie NatTraversalRequest (type 4) au serveur, signé, avec l'adresse de B dans le body
func requestNatTraversalViaServer(target *net.UDPAddr) error {
	if currentPrivateKey == nil || currentName == "" {
		return fmt.Errorf("NAT traversal impossible: pas enregistré (register)")
	}
	serverAddr, err := net.ResolveUDPAddr("udp", ServerUDPAddr)
	if err != nil {
		return err
	}
	body, err := encodeSockaddr(target)
	if err != nil {
		return err
	}

	// Type 4 doit être signé (sujet), et S répond Ok immédiatement (subproto non fiable)
	_, err = requestDataWithTimeout(serverAddr, 4, body, true, 3*time.Second)
	return err
}

// performHandshakeWithTimeout: handshake Hello/HelloReply avec timeout paramétrable.
func performHandshakeWithTimeout(addr *net.UDPAddr, timeout time.Duration) error {
	if currentPrivateKey == nil || currentName == "" {
		return fmt.Errorf("vous devez d'abord vous enregistrer (commande 'register')")
	}

	nameBytes := []byte(currentName)
	body := make([]byte, 4+len(nameBytes))
	binary.BigEndian.PutUint32(body[0:4], 0)
	copy(body[4:], nameBytes)

	_, err := requestDataWithTimeout(addr, 1, body, true, timeout)
	return err
}

// natTraversalPump envoie des NatTraversalRequest (type 4 vers le serveur) tant que ctx n'est pas annulé.
// Le protocole est "unreliable" => retries. [file:1]
func natTraversalPump(ctx context.Context, targetAddr *net.UDPAddr, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()

	// Un premier envoi immédiat (sinon on attend "every" avant le 1er punch)
	_ = requestNatTraversalViaServer(targetAddr)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = requestNatTraversalViaServer(targetAddr)
		}
	}
}

// handshakeOption3Clean :
// - Lance en parallèle un "pump" NAT traversal (punch périodique)
// - Tente plusieurs handshakes directs courts
// - Stoppe automatiquement le pump dès succès (cancel)
func handshakeWithParallelNatTraversal(targetAddr *net.UDPAddr) error {
	// Budget global (évite de boucler trop longtemps)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	// Pump NAT traversal toutes les 700ms tant que pas connecté
	go natTraversalPump(ctx, targetAddr, 700*time.Millisecond)

	// Tentatives handshake (direct) : courtes et progressives
	// Idée: le NAT punch peut rendre la tentative 2/3 effective sans attendre 15s. [file:4]
	timeouts := []time.Duration{1500 * time.Millisecond, 2500 * time.Millisecond, 4 * time.Second}

	var lastErr error
	for _, t := range timeouts {
		select {
		case <-ctx.Done():
			if lastErr != nil {
				return lastErr
			}
			return fmt.Errorf("handshake timeout")
		default:
		}

		if err := performHandshakeWithTimeout(targetAddr, t); err == nil {
			// Succès: stoppe le pump NAT traversal
			cancel()
			return nil
		} else {
			lastErr = err
		}
	}

	// Attendre encore un peu tant que le budget global n'est pas dépassé,
	// avec une dernière tentative "moyenne" (utile sur 5G).
	select {
	case <-ctx.Done():
		return lastErr
	case <-time.After(800 * time.Millisecond):
	}

	if err := performHandshakeWithTimeout(targetAddr, 4*time.Second); err == nil {
		cancel()
		return nil
	} else {
		lastErr = err
	}
	return lastErr
}

// Parse

func parseHelloNameFromBody(body []byte) (string, error) {
	if len(body) < 4 {
		return "", fmt.Errorf("Hello/HelloReply body trop court")
	}
	// body = Extensions(4) + Name(...)
	nameBytes := bytes.TrimRight(body[4:], "\x00")
	return string(nameBytes), nil
}

func sendPingToPeer(addr *net.UDPAddr) {
	randBuf := make([]byte, 4)
	_, _ = rand.Read(randBuf)
	id := binary.BigEndian.Uint32(randBuf)
	sendPacket(addr, 0, id, nil, false)
}

func ensurePeerKeepAlive(addr *net.UDPAddr) {
	k := addrKey(addr)
	if k == "" {
		return
	}

	peerKeepAliveMutex.Lock()
	// Déjà actif -> rien à faire
	if _, ok := peerKeepAlive[k]; ok {
		peerKeepAliveMutex.Unlock()
		return
	}

	stop := make(chan struct{})
	peerKeepAlive[k] = stop
	peerKeepAliveMutex.Unlock()

	// On capture l'adresse à pinger (copie défensive)
	a := &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}

	go func(stopCh <-chan struct{}, peer string, target *net.UDPAddr) {
		ticker := time.NewTicker(2 * time.Minute) // < 4 min (keep NAT mapping)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				sendPingToPeer(target)
			case <-stopCh:
				return
			}
		}
	}(stop, k, a)
}

// -- keepAlive --

func sendPingToServer() {
	host, portStr, err := net.SplitHostPort(ServerUDPAddr)
	if err != nil {
		logDebug("[KeepAlive] Erreur parsing adresse serveur: %v\n", err)
		return
	}
	port, _ := strconv.Atoi(portStr)

	ips, err := net.LookupIP(host)
	if err != nil {
		logDebug("[KeepAlive] Erreur résolution DNS serveur: %v\n", err)
		return
	}

	randBuf := make([]byte, 4)
	rand.Read(randBuf)
	id := binary.BigEndian.Uint32(randBuf)

	for _, ip := range ips {
		serverAddr := &net.UDPAddr{IP: ip, Port: port}
		// Ping = 0, body vide, non signé
		sendPacket(serverAddr, 0, id, nil, false)
		logDebug("[KeepAlive] Ping envoyé au serveur (%s)\n", serverAddr.String())
	}
}

func stopPeerKeepAliveByKey(k string) {
	if k == "" {
		return
	}

	peerKeepAliveMutex.Lock()
	ch, ok := peerKeepAlive[k]
	if ok {
		delete(peerKeepAlive, k)
		close(ch)
	}
	peerKeepAliveMutex.Unlock()
}
