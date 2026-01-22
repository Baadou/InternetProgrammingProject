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

// --- FONCTIONS P2P UDP ---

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
			LogDebug("Echec envoi Hello vers %s: %v\n", serverAddr, err)
		} else {
			fmt.Printf("Message Hello UDP envoyé au serveur (%s).\n", serverAddr)
		}
	}
}

// SendHelloToAddr envoie un Hello manuel à une IP spécifique (pour la commande connect)
func SendHelloToAddr(addr *net.UDPAddr) {
	if CurrentPrivateKey == nil || CurrentName == "" {
		fmt.Println("❌ Vous devez faire 'register' avant de vous connecter.")
		return
	}

	// On génère un ID aléatoire
	randBuf := make([]byte, 4)
	rand.Read(randBuf)
	id := binary.BigEndian.Uint32(randBuf)

	// On crée le paquet Hello (Type 1)
	// makeHelloPacket mettra automatiquement les Extensions à 1 si on a modifié le code précédemment
	packet := makeHelloPacket(1, CurrentName, CurrentPrivateKey, id)

	fmt.Printf("👋 Envoi Hello manuel vers %s...\n", addr.String())
	if _, err := UdpConn.WriteToUDP(packet, addr); err != nil {
		fmt.Printf("❌ Erreur envoi: %v\n", err)
	}
}

// handleUDP écoute les paquets entrants et répond aux Hello du serveur
func HandleUDP() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := UdpConn.ReadFromUDP(buf)
		if err != nil {
			fmt.Printf("Erreur lecture UDP: %v\n", err)
			continue
		}
		LogDebug("[DEBUG] Reçu %d octets de %s\n", n, addr)
		LogDebug("[DEBUG] Hex: %x\n", buf[:n])

		// Analyse minimale du header (7 octets)
		// Id (4) | Type (1) | Length (2)
		if n < 7 {
			LogDebug("[DEBUG] Paquet ignoré (trop court)\n")
			continue
		}
		msgType := buf[4]
		msgLen := binary.BigEndian.Uint16(buf[5:7])
		id := binary.BigEndian.Uint32(buf[0:4])
		LogDebug("[DEBUG] Header analysé : ID=%d, Type=%d, Length=%d\n", id, msgType, msgLen)

		// --- GESTION DES RÉPONSES (Pour le téléchargement / handshake) ---
		// Les réponses sont de type >= 128 (Ok=128, HelloReply=130, RootReply=131, Datum=132, NoDatum=133, Error=129).
		if msgType >= 128 {
			// Mise à jour du timestamp de dernière réponse (pour timeout detection)
			if msgType == 128 { // OK response to Ping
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

			if exists {
				if n < int(7+msgLen) {
					LogDebug("[DEBUG] paquet réponse tronqué: n=%d msgLen=%d\n", n, msgLen)
					continue
				}

				rp := responsePacket{
					msgType:    msgType,
					body:       append([]byte(nil), buf[7:7+msgLen]...),
					signedData: append([]byte(nil), buf[:7+msgLen]...),
					from:       addr,
					signed:     false,
					signature:  nil,
				}

				// Signature optionnelle: 64 bytes après le body, les bytes extra sont ignorés.
				if n >= int(7+msgLen+64) {
					rp.signed = true
					rp.signature = append([]byte(nil), buf[7+msgLen:7+msgLen+64]...)
				}

				if msgType == 130 && n >= int(7+msgLen) {
					// HelloReply body = Extensions(4) + Name...
					if msgLen >= 4 {
						ext := binary.BigEndian.Uint32(buf[7:11])
						nameBytes := buf[11 : 7+msgLen] // Attention aux limites
						name := string(bytes.TrimRight(nameBytes, "\x00"))

						setRelayStatus(name, ext)
						// Pas besoin de log ici, c'est juste pour update la map
					}
				}
				// -----------------------------------------------

				select {
				case ch <- rp:
				default:
					// channel plein => on drop
				}
			}
			continue
		}

		// --- GESTION DES REQUÊTES P2P (Minimal Solution) ---

		// Ping = 0 -> Ok = 128 (corps vide)
		if msgType == 0 && msgLen == 0 {
			// Vérifier si ce pair a été manuellement déconnecté
			k := addrKey(addr)
			if k != "" {
				disconnectedMutex.RLock()
				isDisconnected := disconnectedPeers[k]
				disconnectedMutex.RUnlock()

				if isDisconnected {
					LogDebug("[Ping] Ignoré de %s (pair déconnecté)\n", addr.String())
					continue // Ne pas répondre
				}
			}

			sendPacket(addr, 128, id, nil, false)
			continue
		}

		// Type 2 : RootRequest (Demande du hash racine)
		if msgType == 2 {
			fmt.Printf("[P2P] Reçu RootRequest de %s\n", addr)
			if CurrentPrivateKey == nil {
				fmt.Println("  /! Impossible de répondre : Clé privée manquante (faites 'register').")
				continue
			}
			if RootHash != nil {
				// Réponse : RootReply (131), Signé, Body = RootHash (32 bytes)
				sendPacket(addr, 131, id, RootHash, true)
			} else {
				fmt.Println("  /! Impossible de répondre : Aucun dossier partagé (faites 'share').")
			}
			continue
		}

		// Type 3 : DatumRequest (Demande d'un bloc de données)
		if msgType == 3 {
			if msgLen != 32 {
				continue
			}
			requestedHash := buf[7 : 7+32]
			dbMutex.RLock()
			data, exists := database[string(requestedHash)]
			dbMutex.RUnlock()

			if exists {
				// Réponse : Datum (132), NON signé, Body = Hash(32) || Value(...)
				datumBody := make([]byte, 32+len(data))
				copy(datumBody[:32], requestedHash)
				copy(datumBody[32:], data)
				sendPacket(addr, 132, id, datumBody, false)

			} else {
				// Réponse : NoDatum (133), Signé, Body = Hash demandé
				sendPacket(addr, 133, id, requestedHash, true)
			}
			continue
		}

		// Type 4 : NatTraversalRequest (EXTENSION RELAIS)
		// Le message contient l'adresse de la CIBLE (B).
		// Nous (C) devons prévenir B que l'EXPÉDITEUR (A) veut lui parler.
		if msgType == 4 {
			// 1. Parsing de la CIBLE (B) contenue dans le corps du message
			// Le body est structuré ainsi : [IP (4 ou 16 octets)] [Port (2 octets)]
			if msgLen < 6 {
				LogDebug("[Relais] Drop Type 4: trop court\n")
				continue
			}

			// Extraction manuelle (comme tu fais ailleurs)
			targetIPBytes := buf[7 : 7+msgLen-2]
			targetPort := binary.BigEndian.Uint16(buf[7+msgLen-2 : 7+msgLen])

			// Reconstruction de l'adresse de B
			// Note: on copie les bytes pour éviter les soucis de buffer
			targetIP := make(net.IP, len(targetIPBytes))
			copy(targetIP, targetIPBytes)
			targetAddr := &net.UDPAddr{IP: targetIP, Port: int(targetPort)}

			LogDebug("[Relais] 📡 Demande reçue de %s pour contacter %s\n", addr.String(), targetAddr.String())

			// 2. Préparation du message pour B (Type 5)
			// Ce message doit contenir l'adresse de l'EXPÉDITEUR (A = addr)
			// pour que B sache qui pinguer.

			senderIP := addr.IP
			// Si c'est une IPv4 mappée en IPv6 (::ffff:1.2.3.4), on peut vouloir la nettoyer ou laisser tel quel.
			// Pour faire simple, on envoie tel quel.

			responseBody := make([]byte, len(senderIP)+2)
			copy(responseBody[:len(senderIP)], senderIP)
			binary.BigEndian.PutUint16(responseBody[len(senderIP):], uint16(addr.Port))

			// 3. Envoi du Type 5 à B
			// "sendPacket" gère la signature avec TA clé privée (CurrentPrivateKey).
			// C'est important : B va vérifier TA signature pour accepter le message.
			err := sendPacket(targetAddr, 5, id, responseBody, true) // true = signé
			if err != nil {
				LogDebug("[Relais] ❌ Échec relais vers %s: %v\n", targetAddr, err)
			} else {
				LogDebug("[Relais] ✅ Message relayé vers %s (A -> C -> B)\n", targetAddr)
			}
			continue
		}

		// Type 5 : NatTraversalRequest2 (doit être signé, sinon DROP)
		if msgType == 5 {
			// Vérifier que la signature est présente
			if n < int(7+msgLen+64) {
				LogDebug("[NAT] NatTraversalRequest2 drop: pas de signature (n=%d msgLen=%d)\n", n, msgLen)
				continue
			}

			// Vérifier longueur body = 6 (IPv4) ou 18 (IPv6)
			if msgLen != 6 && msgLen != 18 {
				LogDebug("[NAT] NatTraversalRequest2 drop: taille body invalide (%d)\n", msgLen)
				continue
			}

			// Récupérer le nom du peer émetteur pour vérifier la signature
			senderName, ok := peerNameForAddr(addr)
			if !ok {
				// On ne peut pas vérifier => DROP (conforme "should be dropped if not correctly signed")
				LogDebug("[NAT] NatTraversalRequest2 drop: sender inconnu pour %s\n", addr.String())
				continue
			}

			// Copie défensive des bytes à vérifier/signature
			dataToVerify := make([]byte, 7+msgLen)
			copy(dataToVerify, buf[:7+msgLen])
			signature := make([]byte, 64)
			copy(signature, buf[7+msgLen:7+msgLen+64])

			// Obtenir clé publique du sender et vérifier signature
			keyBytes, err := GetPeerKey(senderName)
			if err != nil {
				LogDebug("[NAT] NatTraversalRequest2 drop: impossible getPeerKey(%s): %v\n", senderName, err)
				continue
			}
			pubKey := decodePublicKey(keyBytes)
			if pubKey == nil || !verifySignature(dataToVerify, signature, pubKey) {
				LogDebug("[NAT] NatTraversalRequest2 drop: signature invalide (sender=%s, addr=%s)\n", senderName, addr.String())
				continue
			}

			// Signature OK: répondre Ok (128) à l'émetteur S
			sendPacket(addr, 128, id, nil, false)

			// Parser l'adresse de A contenue dans le body
			ipLen := int(msgLen) - 2
			peerIP := make([]byte, ipLen)
			copy(peerIP, buf[7:7+ipLen])
			peerPort := binary.BigEndian.Uint16(buf[7+ipLen : 7+int(msgLen)])
			targetAddr := &net.UDPAddr{IP: net.IP(peerIP), Port: int(peerPort)}

			LogDebug("[NAT] NatTraversalRequest2 OK. Envoi Ping à %s\n", targetAddr)

			// Envoyer Ping (0) à A pour ouvrir le NAT
			randBuf := make([]byte, 4)
			rand.Read(randBuf)
			pingId := binary.BigEndian.Uint32(randBuf)
			sendPacket(targetAddr, 0, pingId, nil, false)
			continue
		}

		// Gestion des erreurs renvoyées par le serveur (Type 129)
		if msgType == 129 {
			var errMsg string
			// Header de 7 octets standard
			// Le corps commence à l'offset 7
			if n >= 7+int(msgLen) {
				errMsg = string(buf[7 : 7+int(msgLen)])
			} else {
				errMsg = fmt.Sprintf("[Erreur de taille] %s", string(buf[7:n]))
			}
			fmt.Printf("/! ERREUR REÇUE DU SERVEUR : %s\n", errMsg)
		}

		// Si on reçoit un Hello (Type 1), on doit répondre HelloReply (Type 130)
		// C'est l'étape de vérification du serveur
		// Si on reçoit un Hello (Type 1), on doit répondre HelloReply (Type 130)
		if msgType == 1 {
			LogDebug("[DEBUG] Type HELLO détecté. Tentative de réponse...\n")

			// Hello signé doit contenir : header(7) + body(msgLen) + signature(64)
			if n < int(7+msgLen+64) {
				LogDebug("[DEBUG] Hello drop: trop court pour contenir la signature\n")
				continue
			}
			if msgLen <= 4 {
				LogDebug("[DEBUG] Hello drop: body trop court (pas de Name)\n")
				continue
			}

			// Body = Extensions(4) + Name(...)
			body := buf[7 : 7+msgLen]

			// --- AJOUT : Lecture des Extensions ---
			extensions := binary.BigEndian.Uint32(body[0:4]) // Les 4 premiers octets du body
			senderName, err := parseHelloNameFromBody(body)
			if err != nil || senderName == "" {
				LogDebug("[DEBUG] Hello drop: nom invalide\n")
				continue
			}

			// Récupérer clé via serveur et vérifier (obligatoire)
			keyBytes, err := GetPeerKey(senderName)
			if err != nil {
				LogDebug("[DEBUG] Hello drop: impossible getPeerKey(%s): %v\n", senderName, err)
				continue
			}
			pubKey := decodePublicKey(keyBytes)
			if pubKey == nil {
				LogDebug("[DEBUG] Hello drop: clé publique invalide (%s)\n", senderName)
				continue
			}

			dataToVerify := make([]byte, 7+msgLen)
			copy(dataToVerify, buf[:7+msgLen])

			signature := make([]byte, 64)
			copy(signature, buf[7+msgLen:7+msgLen+64])

			if !verifySignature(dataToVerify, signature, pubKey) {
				LogDebug("[DEBUG] Hello drop: signature invalide (%s)\n", senderName)
				continue
			}

			// Signature OK => apprendre l'association
			RememberPeerNameForAddr(addr, senderName)

			EnsurePeerKeepAlive(addr)

			// --- AJOUT : Enregistrement du statut Relais ---
			setRelayStatus(senderName, extensions)
			LogDebug("[Info] Pair %s : Relais = %v\n", senderName, IsPeerRelay(senderName))

			// Répondre HelloReply (130) signé
			if CurrentPrivateKey == nil || CurrentName == "" {
				LogDebug("[DEBUG] Impossible de répondre HelloReply: pas enregistré (register).\n")
				continue
			}

			reply := makeHelloPacket(130, CurrentName, CurrentPrivateKey, id)
			if _, err := UdpConn.WriteToUDP(reply, addr); err != nil {
				LogDebug("[DEBUG] Erreur envoi HelloReply vers %s: %v\n", addr, err)
				continue
			}
			LogDebug("[DEBUG] HelloReply envoyé à %s\n", addr)
			continue
		}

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
	binary.BigEndian.PutUint32(buf[7:11], 0) //extansions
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

	// Signature (si requise)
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

	// Affiche l'envoi même sans debug pour tracer les tentatives
	if msgType == 1 { // Hello
		fmt.Printf("Envoi Hello vers %s\n", addr.String())
	}

	if msgType == 0 { // Ping
		LogDebug(">> Envoi Ping vers %s\n", addr.String())
	}

	if _, err := UdpConn.WriteToUDP(buf, addr); err != nil {
		LogDebug("[DEBUG] sendPacket: WriteToUDP error: %v\n", err)
		return err
	}
	return nil
}

// requestData envoie une requête et attend la réponse via channel
func requestData(addr *net.UDPAddr, msgType uint8, body []byte, sign bool) ([]byte, error) {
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

		// Vérif signatures requises (HelloReply/RootReply/NoDatum)
		if err := verifySignedReplyIfRequired(resp); err != nil {
			return nil, err
		}

		if resp.msgType == 129 { // Error
			return nil, fmt.Errorf("erreur distante: %s", string(resp.body))
		}
		if resp.msgType == 133 { // NoDatum (déjà vérifié)
			return nil, fmt.Errorf("pair a répondu NoDatum (donnée introuvable)")
		}

		// Décodage Datum: Body = Hash(32) || Value(...)
		if msgType == 3 && resp.msgType == 132 {
			if len(resp.body) < 32 {
				return nil, fmt.Errorf("Datum invalide: body trop court (%d)", len(resp.body))
			}
			gotHash := resp.body[:32]
			value := resp.body[32:]

			if body == nil || len(body) != 32 || !bytes.Equal(gotHash, body) {
				return nil, fmt.Errorf("Datum invalide: hash réponse != hash demandé, %d, %t", len(body), bytes.Equal(gotHash, body))
			}
			sum := sha256.Sum256(value)
			if !bytes.Equal(sum[:], gotHash) {
				return nil, fmt.Errorf("Datum invalide: sha256(value) != hash")
			}
			return value, nil
		}

		return resp.body, nil

	case <-time.After(5 * time.Second):
		return nil, fmt.Errorf("timeout")
	}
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
		// Datum(132) et Ok(128) ne sont pas requis signés
		return nil
	}
}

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
		ticker := time.NewTicker(2 * time.Minute) // < 4 min (keep NAT mapping)
		defer ticker.Stop()

		failedPings := 0
		const maxFailedPings = 2 // 2 échecs = 4 minutes sans réponse

		for {
			select {
			case <-ticker.C:
				// Vérifier si on a reçu une réponse récemment
				peerResponseMutex.RLock()
				lastResp, exists := peerLastResponse[peer]
				peerResponseMutex.RUnlock()

				if exists && time.Since(lastResp) < 3*time.Minute {
					// Réponse récente : réinitialiser le compteur
					failedPings = 0
				} else {
					// Pas de réponse récente
					failedPings++
					LogDebug("[KeepAlive] %s: pas de réponse (%d/%d)\n", peer, failedPings, maxFailedPings)

					if failedPings >= maxFailedPings {
						fmt.Printf("⚠️  Connexion perdue avec %s (timeout). Nettoyage...\n", peer)
						stopPeerKeepAliveByKey(peer)
						return
					}
				}

				// Envoyer le ping
				// Si c'est le serveur, on laisse main.go gérer le ping pour éviter les doublons
				if !isServer(target) {
					sendPingToPeer(target)
				}

			case <-stopCh:
				return
			}
		}
	}(stop, k, a)
}

// -- keepAlive --

func SendPingToServer() {
	host, portStr, err := net.SplitHostPort(ServerUDPAddr)
	if err != nil {
		LogDebug("[KeepAlive] Erreur parsing adresse serveur: %v\n", err)
		return
	}
	port, _ := strconv.Atoi(portStr)

	ips, err := net.LookupIP(host)
	if err != nil {
		LogDebug("[KeepAlive] Erreur résolution DNS serveur: %v\n", err)
		return
	}

	randBuf := make([]byte, 4)
	rand.Read(randBuf)
	id := binary.BigEndian.Uint32(randBuf)

	for _, ip := range ips {
		serverAddr := &net.UDPAddr{IP: ip, Port: port}
		// Ping = 0, body vide, non signé
		sendPacket(serverAddr, 0, id, nil, false)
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
			stopPeerKeepAliveByKey(k) // Cette fonction gère son propre verrouillage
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

// isServer vérifie si l'adresse donnée correspond à celle du serveur
func isServer(addr *net.UDPAddr) bool {
	host, portStr, err := net.SplitHostPort(ServerUDPAddr)
	if err != nil {
		return false
	}
	sPort, _ := strconv.Atoi(portStr)
	if addr.Port != sPort {
		return false
	}
	if ips, err := net.LookupIP(host); err == nil {
		for _, ip := range ips {
			if ip.Equal(addr.IP) {
				return true
			}
		}
	}
	return false
}
