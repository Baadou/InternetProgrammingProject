package src

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

// handleUDP écoute les paquets entrants et répartit vers les handlers dédiés
func HandleUDP() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := UdpConn.ReadFromUDP(buf)
		if err != nil {
			fmt.Printf("Erreur lecture UDP: %v\n", err)
			continue
		}
		handleIncomingPacket(buf[:n], addr)
	}
}

// handleIncomingPacket analyse le paquet UDP reçu et appelle le handler approprié
func handleIncomingPacket(packet []byte, addr *net.UDPAddr) {
	n := len(packet)
	LogDebug("[DEBUG] Reçu %d octets de %s\n", n, addr)
	LogDebug("[DEBUG] Hex: %x\n", packet)

	if n < 7 {
		LogDebug("[DEBUG] Paquet ignoré (trop court)\n")
		return
	}

	msgType := packet[4]
	msgLen := binary.BigEndian.Uint16(packet[5:7])
	id := binary.BigEndian.Uint32(packet[0:4])
	LogDebug("[DEBUG] Header analysé : ID=%d, Type=%d, Length=%d\n", id, msgType, msgLen)

	if msgType >= 128 {
		LogDebug("📥 Réponse UDP de type %d reçue de %s\n", msgType, addr)
		handleUDPResponse(packet, addr, msgType, msgLen, id)
		return
	}

	switch msgType {
	case 0:
		LogDebug("📥 Ping reçu de %s\n", addr)
		handlePing(packet, addr, id, msgLen)
	case 1:
		LogDebug("📥 Hello reçu de %s\n", addr)
		handleHello(packet, addr, id, msgLen)
	case 2:
		LogDebug("📥 RootRequest reçu de %s\n", addr)
		handleRootRequest(addr, id)
	case 3:
		LogDebug("📥 DatumRequest reçu de %s\n", addr)
		handleDatumRequest(packet, addr, id, msgLen)
	case 4:
		LogDebug("📥 NatTraversalRequest reçu de %s\n", addr)
		handleNatTraversalRequest(packet, addr, id, msgLen)
	case 5:
		LogDebug("📥 NatTraversalRequest2 reçu de %s\n", addr)
		handleNatTraversalRequest2(packet, addr, id, msgLen)
	case 129:
		LogDebug("📥 ErrorPacket reçu de %s\n", addr)
		handleErrorPacket(packet, msgLen)
	default:
		LogDebug("📥 Type inconnu %d reçu de %s, ignoré\n", msgType, addr)
		LogDebug("[DEBUG] Type inconnu %d ignoré\n", msgType)
	}
}

// handleUDPResponse traite les paquets de réponse reçus
func handleUDPResponse(packet []byte, addr *net.UDPAddr, msgType uint8, msgLen uint16, id uint32) {
	n := len(packet)
	if msgType == 128 {
		LogDebug("📥 OK reçu de %s\n", addr)
		k := addrKey(addr)
		if k != "" {
			peerResponseMutex.Lock()
			peerLastResponse[k] = time.Now()
			peerResponseMutex.Unlock()
		}
	}

	pendingMutex.Lock()
	ch, exists := pendingRequests[id]
	pendingMutex.Unlock()

	if !exists {
		return
	}

	if n < int(7+msgLen) {
		LogDebug("[DEBUG] paquet réponse tronqué: n=%d msgLen=%d\n", n, msgLen)
		return
	}

	rp := responsePacket{
		msgType:    msgType,
		body:       append([]byte(nil), packet[7:7+msgLen]...),
		signedData: append([]byte(nil), packet[:7+msgLen]...),
		from:       addr,
		signed:     false,
		signature:  nil,
	}

	if n >= int(7+msgLen+64) {
		rp.signed = true
		rp.signature = append([]byte(nil), packet[7+msgLen:7+msgLen+64]...)
	}

	if msgType == 130 && n >= int(7+msgLen) && msgLen >= 4 {
		LogDebug("📥 HelloReply reçu de %s\n", addr)
		ext := binary.BigEndian.Uint32(packet[7:11])
		nameBytes := packet[11 : 7+msgLen]
		name := string(bytes.TrimRight(nameBytes, "\x00"))
		setRelayStatus(name, ext)
	}

	select {
	case ch <- rp:
	default:
		// channel plein => on drop
	}
}

// handlePing traite les paquets Ping reçus
func handlePing(packet []byte, addr *net.UDPAddr, id uint32, msgLen uint16) {
	if msgLen != 0 {
		return
	}

	k := addrKey(addr)
	if k != "" {
		disconnectedMutex.RLock()
		isDisconnected := disconnectedPeers[k]
		disconnectedMutex.RUnlock()

		if isDisconnected {
			LogDebug("[Ping] Ignoré de %s (pair déconnecté)\n", addr.String())
			return
		}
	}
	sendPacket(addr, 128, id, nil, false)
}

// handleRootRequest traite les paquets RootRequest reçus
func handleRootRequest(addr *net.UDPAddr, id uint32) {
	if CurrentPrivateKey == nil {
		fmt.Println("  /! Impossible de répondre : Clé privée manquante (faites 'register').")
		return
	}
	if RootHash != nil {
		sendPacket(addr, 131, id, RootHash, true)
	} else {
		fmt.Println("  /! Impossible de répondre : Aucun dossier partagé (faites 'share').")
	}
}

// handleDatumRequest traite les paquets DatumRequest reçus
func handleDatumRequest(packet []byte, addr *net.UDPAddr, id uint32, msgLen uint16) {
	if msgLen != 32 {
		return
	}
	requestedHash := packet[7 : 7+32]
	dbMutex.RLock()
	data, exists := database[string(requestedHash)]
	dbMutex.RUnlock()
	if exists {
		datumBody := make([]byte, 32+len(data))
		copy(datumBody[:32], requestedHash)
		copy(datumBody[32:], data)
		sendPacket(addr, 132, id, datumBody, false)
		return
	}

	sendPacket(addr, 133, id, requestedHash, true)
}

// handleNatTraversalRequest traite les paquets NatTraversalRequest reçus
func handleNatTraversalRequest(packet []byte, addr *net.UDPAddr, id uint32, msgLen uint16) {
	if msgLen < 6 {
		LogDebug("[Relais] Drop Type 4: trop court\n")
		return
	}
	targetIPBytes := packet[7 : 7+msgLen-2]
	targetPort := binary.BigEndian.Uint16(packet[7+msgLen-2 : 7+msgLen])
	targetIP := make(net.IP, len(targetIPBytes))
	copy(targetIP, targetIPBytes)
	targetAddr := &net.UDPAddr{IP: targetIP, Port: int(targetPort)}
	LogDebug("[Relais] 📡 Demande reçue de %s pour contacter %s\n", addr.String(), targetAddr.String())
	senderIP := addr.IP
	responseBody := make([]byte, len(senderIP)+2)
	copy(responseBody[:len(senderIP)], senderIP)
	binary.BigEndian.PutUint16(responseBody[len(senderIP):], uint16(addr.Port))
	if err := sendPacket(targetAddr, 5, id, responseBody, true); err != nil {
		LogDebug("[Relais] ❌ Échec relais vers %s: %v\n", targetAddr, err)
		return
	}
	LogDebug("[Relais] ✅ Message relayé vers %s (A -> C -> B)\n", targetAddr)
}

// handleNatTraversalRequest2 traite les paquets NatTraversalRequest2 reçus
func handleNatTraversalRequest2(packet []byte, addr *net.UDPAddr, id uint32, msgLen uint16) {
	n := len(packet)
	if n < int(7+msgLen+64) {
		LogDebug("[NAT] NatTraversalRequest2 drop: pas de signature (n=%d msgLen=%d)\n", n, msgLen)
		return
	}
	if msgLen != 6 && msgLen != 18 {
		LogDebug("[NAT] NatTraversalRequest2 drop: taille body invalide (%d)\n", msgLen)
		return
	}
	senderName, ok := peerNameForAddr(addr)
	if !ok {
		LogDebug("[NAT] NatTraversalRequest2 drop: sender inconnu pour %s\n", addr.String())
		return
	}
	// Afficher quel serveur/relais nous aide
	actorType := "pair relais"
	if IsPeerRelay(senderName) {
		actorType = "serveur central"
	}
	fmt.Printf("🔔 NAT Traversal: aide reçue de %s [%s] (%s)\n", senderName, addr.String(), actorType)
	dataToVerify := make([]byte, 7+msgLen)
	copy(dataToVerify, packet[:7+msgLen])
	signature := make([]byte, 64)
	copy(signature, packet[7+msgLen:7+msgLen+64])
	keyBytes, err := GetPeerKey(senderName)
	if err != nil {
		LogDebug("[NAT] NatTraversalRequest2 drop: impossible getPeerKey(%s): %v\n", senderName, err)
		return
	}
	pubKey := decodePublicKey(keyBytes)
	if pubKey == nil || !verifySignature(dataToVerify, signature, pubKey) {
		LogDebug("[NAT] NatTraversalRequest2 drop: signature invalide (sender=%s, addr=%s)\n", senderName, addr.String())
		return
	}
	sendPacket(addr, 128, id, nil, false)
	ipLen := int(msgLen) - 2
	peerIP := make([]byte, ipLen)
	copy(peerIP, packet[7:7+ipLen])
	peerPort := binary.BigEndian.Uint16(packet[7+ipLen : 7+int(msgLen)])
	targetAddr := &net.UDPAddr{IP: net.IP(peerIP), Port: int(peerPort)}
	LogDebug("[NAT] NatTraversalRequest2 OK. Envoi Ping à %s\n", targetAddr)
	randBuf := make([]byte, 4)
	rand.Read(randBuf)
	pingId := binary.BigEndian.Uint32(randBuf)
	sendPacket(targetAddr, 0, pingId, nil, false)
}

// handleErrorPacket traite les paquets ErrorPacket reçus
func handleErrorPacket(packet []byte, msgLen uint16) {
	n := len(packet)
	var errMsg string
	if n >= 7+int(msgLen) {
		errMsg = string(packet[7 : 7+int(msgLen)])
	} else {
		errMsg = fmt.Sprintf("[Erreur de taille] %s", string(packet[7:]))
	}
	fmt.Printf("/! ERREUR REÇUE DU SERVEUR : %s\n", errMsg)
}

// handleHello traite les paquets Hello reçus
func handleHello(packet []byte, addr *net.UDPAddr, id uint32, msgLen uint16) {
	n := len(packet)
	LogDebug("[DEBUG] Type HELLO détecté. Tentative de réponse...\n")

	if n < int(7+msgLen+64) {
		LogDebug("[DEBUG] Hello drop: trop court pour contenir la signature\n")
		return
	}
	if msgLen <= 4 {
		LogDebug("[DEBUG] Hello drop: body trop court (pas de Name)\n")
		return
	}

	body := packet[7 : 7+msgLen]
	extensions := binary.BigEndian.Uint32(body[0:4])
	senderName, err := parseHelloNameFromBody(body)
	if err != nil || senderName == "" {
		LogDebug("[DEBUG] Hello drop: nom invalide\n")
		return
	}

	keyBytes, err := GetPeerKey(senderName)
	if err != nil {
		LogDebug("[DEBUG] Hello drop: impossible getPeerKey(%s): %v\n", senderName, err)
		return
	}
	pubKey := decodePublicKey(keyBytes)
	if pubKey == nil {
		LogDebug("[DEBUG] Hello drop: clé publique invalide (%s)\n", senderName)
		return
	}

	dataToVerify := make([]byte, 7+msgLen)
	copy(dataToVerify, packet[:7+msgLen])
	signature := make([]byte, 64)
	copy(signature, packet[7+msgLen:7+msgLen+64])

	if !verifySignature(dataToVerify, signature, pubKey) {
		LogDebug("[DEBUG] Hello drop: signature invalide (%s)\n", senderName)
		return
	}

	RememberPeerNameForAddr(addr, senderName)
	EnsurePeerKeepAlive(addr)
	setRelayStatus(senderName, extensions)
	LogDebug("[Info] Pair %s : Relais = %v\n", senderName, IsPeerRelay(senderName))

	if CurrentPrivateKey == nil || CurrentName == "" {
		LogDebug("[DEBUG] Impossible de répondre HelloReply: pas enregistré (register).\n")
		return
	}

	reply := makeHelloPacket(130, CurrentName, CurrentPrivateKey, id)
	if _, err := UdpConn.WriteToUDP(reply, addr); err != nil {
		LogDebug("[DEBUG] Erreur envoi HelloReply vers %s: %v\n", addr, err)
		return
	}
	LogDebug("📤 HelloReply envoyé à %s\n", senderName)
	LogDebug("[DEBUG] HelloReply envoyé à %s\n", addr)
}

// sendHelloToServer envoie un message Hello (Type 1) au serveur
func SendHelloToServer(name string, key *ecdsa.PrivateKey) {
	host, portStr, err := net.SplitHostPort(ServerUDPAddr)
	if err != nil {
		fmt.Printf("Erreur parsing adresse serveur: %v\n", err)
		return
	}
	port, _ := strconv.Atoi(portStr)

	// Récupérer toutes les IPs du serveur (IPv4 et IPv6)
	ips, err := net.LookupIP(host)
	if err != nil {
		fmt.Printf("Erreur résolution DNS serveur: %v\n", err)
		return
	}

	// Générer un ID aléatoire
	randBuf := make([]byte, 4)
	rand.Read(randBuf)
	id := binary.BigEndian.Uint32(randBuf)
	packet := makeHelloPacket(1, name, key, id) // Type 1 = Hello

	for _, ip := range ips {
		serverAddr := &net.UDPAddr{IP: ip, Port: port}
		if _, err := UdpConn.WriteToUDP(packet, serverAddr); err != nil {
			LogDebug("❌ Echec envoi Hello vers %s: %v\n", serverAddr, err)
		} else {
			LogDebug("📤 Message Hello UDP envoyé au serveur (%s).\n", serverAddr)
		}
	}
}

// SendHelloToAddr envoie un Hello manuel à une IP spécifique (pour la commande connect)
func SendHelloToAddr(addr *net.UDPAddr) {
	if CurrentPrivateKey == nil || CurrentName == "" {
		fmt.Println(" Vous devez faire 'register' avant de vous connecter.")
		return
	}

	// On génère un ID aléatoire
	randBuf := make([]byte, 4)
	rand.Read(randBuf)
	id := binary.BigEndian.Uint32(randBuf)

	// On crée le paquet Hello (Type 1)
	// makeHelloPacket mettra automatiquement les Extensions à 1 si on a modifié le code précédemment
	packet := makeHelloPacket(1, CurrentName, CurrentPrivateKey, id)

	LogDebug("👋 Envoi Hello manuel vers %s...\n", addr.String())
	if _, err := UdpConn.WriteToUDP(packet, addr); err != nil {
		LogDebug("❌ Erreur envoi: %v\n", err)
	}
}

// makeHelloPacket construit un paquet Hello ou HelloReply signé
func makeHelloPacket(msgType uint8, name string, key *ecdsa.PrivateKey, id uint32) []byte {
	// Structure:
	// Header: Id (4), Type (1), Length (2) -> 7 octets sur le réseau
	// Body: Extensions (4), Name (len(name))
	// Signature: (64)

	nameBytes := []byte(name)
	bodyLen := 4 + len(nameBytes) // Extensions (4 octets) + Nom
	totalLen := 7 + bodyLen + 64  // Header(7) + Body + Signature(64)

	buf := make([]byte, totalLen)

	// 1. Header
	binary.BigEndian.PutUint32(buf[0:4], id)

	buf[4] = msgType
	binary.BigEndian.PutUint16(buf[5:7], uint16(bodyLen))

	// 2. Body
	// Extensions (32 bits) commence à l'offset 7 sur le réseau
	binary.BigEndian.PutUint32(buf[7:11], 1) //extensions relais = 1
	// Name
	copy(buf[11:], nameBytes)

	// 3. Signature
	dataToSign := buf[:7+bodyLen]

	signature, err := signMessage(dataToSign, key)
	if err != nil {
		fmt.Printf("Erreur signature: %v\n", err)
		return buf
	}
	copy(buf[7+bodyLen:], signature)
	return buf
}

// sendPacket est une fonction générique pour envoyer des paquets P2P
func sendPacket(addr *net.UDPAddr, msgType uint8, id uint32, body []byte, sign bool) error {
	bodyLen := len(body)
	totalLen := 7 + bodyLen
	if sign {
		totalLen += 64
	}

	buf := make([]byte, totalLen)

	// Header
	binary.BigEndian.PutUint32(buf[0:4], id)
	buf[4] = msgType
	binary.BigEndian.PutUint16(buf[5:7], uint16(bodyLen))

	// Body
	if bodyLen > 0 {
		copy(buf[7:7+bodyLen], body)
	}

	// Signature
	if sign {
		if CurrentPrivateKey == nil {
			LogDebug("[DEBUG] sendPacket: signature requise mais pas de clé privée\n")
			return fmt.Errorf("signature requise mais pas de clé privée")
		}
		sig, err := signMessage(buf[:7+bodyLen], CurrentPrivateKey) // signature sur header+body [file:1]
		if err != nil {
			LogDebug("[DEBUG] sendPacket: erreur signature: %v\n", err)
			return err
		}
		copy(buf[7+bodyLen:], sig)
	}

	// Affiche l'envoi en debug
	switch msgType {
	case 0:
		LogDebug("📤 Envoi Ping à %s\n", addr)
	case 1:
		LogDebug("📤 Envoi Hello à %s\n", addr)
	case 2:
		LogDebug("📤 Envoi RootRequest à %s\n", addr)
	case 3:
		LogDebug("📤 Envoi DatumRequest à %s\n", addr)
	case 4:
		LogDebug("📤 Envoi NatTraversalRequest à %s\n", addr)
	case 5:
		LogDebug("📤 Envoi NatTraversalRequest2 à %s\n", addr)
	}

	if _, err := UdpConn.WriteToUDP(buf, addr); err != nil {
		LogDebug("[DEBUG] sendPacket: WriteToUDP error: %v\n", err)
		return err
	}
	return nil
}

// requestData envoie une requête et attend la réponse via channel (timeout par défaut: 5s)
func requestData(addr *net.UDPAddr, msgType uint8, body []byte, sign bool) ([]byte, error) {
	return requestDataWithTimeout(addr, msgType, body, sign, 5*time.Second)
}

func requestDataWithTimeout(addr *net.UDPAddr, msgType uint8, body []byte, sign bool, timeout time.Duration) ([]byte, error) {
	randBuf := make([]byte, 4)
	rand.Read(randBuf)
	id := binary.BigEndian.Uint32(randBuf)

	ch := make(chan responsePacket, 1)
	pendingMutex.Lock()
	pendingRequests[id] = ch
	pendingMutex.Unlock()

	defer func() {
		pendingMutex.Lock()
		delete(pendingRequests, id)
		pendingMutex.Unlock()
	}()

	if err := sendPacket(addr, msgType, id, body, sign); err != nil {
		return nil, err
	}

	select {
	case resp := <-ch:
		if !expectedReplyOK(msgType, resp.msgType) {
			return nil, fmt.Errorf("réponse inattendue: reqType=%d respType=%d", msgType, resp.msgType)
		}

		if err := verifySignedReplyIfRequired(resp); err != nil {
			return nil, err
		}

		if resp.msgType == 129 {
			return nil, fmt.Errorf("erreur distante: %s", string(resp.body))
		}
		if resp.msgType == 133 {
			return nil, fmt.Errorf("pair a répondu NoDatum")
		}

		if msgType == 3 && resp.msgType == 132 {
			if len(resp.body) < 32 {
				return nil, fmt.Errorf("Datum invalide: body trop court (%d)", len(resp.body))
			}
			gotHash := resp.body[:32]
			value := resp.body[32:]
			if body == nil || len(body) != 32 || !bytes.Equal(gotHash, body) {
				return nil, fmt.Errorf("Datum invalide: hash réponse != hash demandé")
			}
			sum := sha256.Sum256(value)
			if !bytes.Equal(sum[:], gotHash) {
				return nil, fmt.Errorf("Datum invalide: sha256(value) != hash")
			}
			return value, nil
		}

		return resp.body, nil

	case <-time.After(timeout):
		return nil, fmt.Errorf("timeout")
	}
}

func expectedReplyOK(reqType, respType uint8) bool {
	switch reqType {
	case 0: // Ping
		return respType == 128 || respType == 129
	case 1: // Hello
		return respType == 130 || respType == 129
	case 2: // RootRequest
		return respType == 131 || respType == 129
	case 3: // DatumRequest
		return respType == 132 || respType == 133 || respType == 129
	case 4: // NatTraversalRequest
		return respType == 128 || respType == 129
	case 5: // NatTraversalRequest2
		return respType == 128 || respType == 129
	default:
		// permissif
		return true
	}
}

func verifySignedReplyIfRequired(resp responsePacket) error {
	// Le sujet impose la signature pour HelloReply(130), RootReply(131), NoDatum(133). [project.pdf]
	switch resp.msgType {
	case 130: // HelloReply (signé)
		if !resp.signed || len(resp.signature) != 64 {
			return fmt.Errorf("HelloReply non signé (invalide)")
		}
		senderName, err := parseHelloNameFromBody(resp.body)
		if err != nil {
			return fmt.Errorf("HelloReply invalide: %v", err)
		}

		keyBytes, err := GetPeerKey(senderName)
		if err != nil {
			return fmt.Errorf("HelloReply: impossible de récupérer la clé de %s: %v", senderName, err)
		}
		pubKey := decodePublicKey(keyBytes)
		if pubKey == nil {
			return fmt.Errorf("HelloReply: clé publique invalide pour %s", senderName)
		}
		if !verifySignature(resp.signedData, resp.signature, pubKey) {
			return fmt.Errorf("HelloReply: signature invalide (sender=%s)", senderName)
		}
		// Association apprise: utile pour vérifier RootReply/NoDatum ensuite et pour NAT traversal.
		RememberPeerNameForAddr(resp.from, senderName)
		return nil
	case 131: // RootReply (signé)
		if !resp.signed || len(resp.signature) != 64 {
			return fmt.Errorf("RootReply non signé (invalide)")
		}
		peerName, ok := peerNameForAddr(resp.from)
		if !ok {
			return fmt.Errorf("RootReply: peer inconnu pour %s (pas d'association)", resp.from.String())
		}
		keyBytes, err := GetPeerKey(peerName)
		if err != nil {
			return fmt.Errorf("RootReply: impossible de récupérer la clé de %s: %v", peerName, err)
		}
		pubKey := decodePublicKey(keyBytes)
		if pubKey == nil {
			return fmt.Errorf("RootReply: clé publique invalide pour %s", peerName)
		}
		if !verifySignature(resp.signedData, resp.signature, pubKey) {
			return fmt.Errorf("RootReply: signature invalide (peer=%s)", peerName)
		}
		return nil
	case 133: // NoDatum (signé)
		if !resp.signed || len(resp.signature) != 64 {
			return fmt.Errorf("NoDatum non signé (invalide)")
		}
		peerName, ok := peerNameForAddr(resp.from)
		if !ok {
			return fmt.Errorf("NoDatum: peer inconnu pour %s (pas d'association)", resp.from.String())
		}
		keyBytes, err := GetPeerKey(peerName)
		if err != nil {
			return fmt.Errorf("NoDatum: impossible de récupérer la clé de %s: %v", peerName, err)
		}
		pubKey := decodePublicKey(keyBytes)
		if pubKey == nil {
			return fmt.Errorf("NoDatum: clé publique invalide pour %s", peerName)
		}
		if !verifySignature(resp.signedData, resp.signature, pubKey) {
			return fmt.Errorf("NoDatum: signature invalide (peer=%s)", peerName)
		}
		return nil
	default:
		return nil
	}
}

const (
	pingInterval   = 30 * time.Second
	assocExpiryMin = 5 * time.Minute
)

func sendPingToPeer(addr *net.UDPAddr) {
	randBuf := make([]byte, 4)
	_, _ = rand.Read(randBuf)
	id := binary.BigEndian.Uint32(randBuf)
	sendPacket(addr, 0, id, nil, false)
}

func EnsurePeerKeepAlive(addr *net.UDPAddr) {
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

	// Initialiser le timestamp de dernière réponse
	peerResponseMutex.Lock()
	peerLastResponse[k] = time.Now()
	peerResponseMutex.Unlock()

	// Retirer de la blacklist si présent (reconnexion)
	disconnectedMutex.Lock()
	delete(disconnectedPeers, k)
	disconnectedMutex.Unlock()

	// On capture l'adresse à pinger (copie défensive)
	a := &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}

	go func(stopCh <-chan struct{}, peer string, target *net.UDPAddr) {
		ticker := time.NewTicker(pingInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				// Vérifier expiration d'association (>= 5 minutes sans message)
				peerResponseMutex.RLock()
				lastResp, exists := peerLastResponse[peer]
				peerResponseMutex.RUnlock()

				if exists && time.Since(lastResp) >= assocExpiryMin {
					fmt.Printf("⚠️  Association expirée avec %s (≥5 min sans message). Nettoyage...\n", peer)
					stopPeerKeepAliveByKey(peer)
					return
				}

				// Envoyer le ping périodique (maintient NAT et association)
				sendPingToPeer(target)

			case <-stopCh:
				return
			}
		}
	}(stop, k, a)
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

var (
	peerRelayStatus = make(map[string]bool) // Stocke si un pair est un relais
	relayMutex      sync.RWMutex
)

// IsPeerRelay renvoie true si le pair a annoncé être un relais (Bit 0 à 1)
func IsPeerRelay(name string) bool {
	relayMutex.RLock()
	defer relayMutex.RUnlock()
	return peerRelayStatus[name]
}

// setRelayStatus met à jour le statut quand on reçoit un Hello
func setRelayStatus(name string, extensions uint32) {
	relayMutex.Lock()
	defer relayMutex.Unlock()
	// Vérifie si le bit de droite (0) est à 1
	isRelay := (extensions & 1) == 1
	// N'afficher que si le statut change (évite les doublons IPv4/IPv6)
	previousStatus, existed := peerRelayStatus[name]
	if isRelay && (!existed || !previousStatus) {
		fmt.Printf("🔄 Le pair %s est un relais.\n", name)
	}
	peerRelayStatus[name] = isRelay
}

// GetActivePeerAddr cherche si un pair est déjà connecté et maintenu en vie
func GetActivePeerAddr(targetName string) *net.UDPAddr {
	peerKeepAliveMutex.Lock()
	defer peerKeepAliveMutex.Unlock()

	addrToPeerMutex.RLock()
	defer addrToPeerMutex.RUnlock()

	// On parcourt les connexions actives (KeepAlive)
	for addrKey := range peerKeepAlive {
		// On regarde si cette IP correspond au nom cherché
		if name, ok := addrToPeerName[addrKey]; ok {
			if name == targetName {
				// Trouvé ! On résout l'adresse
				addr, _ := net.ResolveUDPAddr("udp", addrKey)
				return addr
			}
		}
	}
	return nil
}

// CountActivePeers retourne le nombre de connexions maintenues
func CountActivePeers() int {
	peerKeepAliveMutex.Lock()
	defer peerKeepAliveMutex.Unlock()
	return len(peerKeepAlive)
}

// DisconnectPeer arrête le maintien de connexion (KeepAlive) pour un pair donné
func DisconnectPeer(targetName string) int {
	var keysToStop []string

	// 1. On cherche les adresses (clés IP:Port) associées à ce nom
	addrToPeerMutex.RLock()
	for k, name := range addrToPeerName {
		if name == targetName {
			keysToStop = append(keysToStop, k)
		}
	}
	addrToPeerMutex.RUnlock()

	// 2. Si on ne trouve personne, on retourne 0
	if len(keysToStop) == 0 {
		return 0
	}

	// 3. On coupe le KeepAlive pour chaque adresse trouvée
	count := 0
	for _, k := range keysToStop {
		fmt.Printf("🔌 Déconnexion de %s...\n", k)
		// On vérifie d'abord si une connexion est vraiment active
		peerKeepAliveMutex.Lock()
		_, isActive := peerKeepAlive[k]
		peerKeepAliveMutex.Unlock()
		if isActive {
			stopPeerKeepAliveByKey(k)
			count++
		}
		// Ajouter à la blacklist pour ignorer les pings futurs
		disconnectedMutex.Lock()
		disconnectedPeers[k] = true
		disconnectedMutex.Unlock()
		// Nettoyer le timestamp de réponse
		peerResponseMutex.Lock()
		delete(peerLastResponse, k)
		peerResponseMutex.Unlock()
	}
	return count
}
