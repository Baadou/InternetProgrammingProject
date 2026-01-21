package src

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

// --- Nat traversal ---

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

// Envoie NatTraversalRequest (type 4) au serveur, signé, avec l'adresse de B dans le body
// INTELLIGENCE AJOUTÉE : On choisit l'IP du serveur (v4 ou v6) pour matcher le protocole de la cible.
func requestNatTraversalViaServer(target *net.UDPAddr) error {
	if CurrentPrivateKey == nil || CurrentName == "" {
		return fmt.Errorf("NAT traversal impossible: pas enregistré (register)")
	}

	// 1. On récupère le port et l'hôte du serveur
	host, portStr, err := net.SplitHostPort(ServerUDPAddr)
	if err != nil {
		return err
	}
	port, _ := strconv.Atoi(portStr)

	// 2. On récupère TOUTES les IPs du serveur (v4 et v6)
	serverIPs, err := net.LookupIP(host)
	if err != nil {
		return err
	}

	// 3. On détermine ce qu'on cherche (v4 ou v6 ?) selon la cible
	targetIsV4 := (target.IP.To4() != nil)
	var serverAddr *net.UDPAddr

	// 4. On cherche l'IP du serveur qui correspond au protocole de la cible
	for _, ip := range serverIPs {
		ipIsV4 := (ip.To4() != nil)

		if targetIsV4 && ipIsV4 {
			// Cible v4 -> On parle au serveur en v4
			serverAddr = &net.UDPAddr{IP: ip, Port: port}
			break
		}
		if !targetIsV4 && !ipIsV4 {
			// Cible v6 -> On parle au serveur en v6 !
			// C'est ICI que ça corrige le bug de ton collègue.
			serverAddr = &net.UDPAddr{IP: ip, Port: port}
			break
		}
	}

	if serverAddr == nil {
		// Fallback: si on n'a pas trouvé de correspondance parfaite (rare), on prend celle par défaut
		serverAddr, _ = net.ResolveUDPAddr("udp", ServerUDPAddr)
		LogDebug("[NAT] Pas d'IP serveur correspondante trouvée, fallback sur défaut.\n")
	} else {
		LogDebug("[NAT] Cible %s detected. Envoi demande au serveur via %s\n",
			map[bool]string{true: "IPv4", false: "IPv6"}[targetIsV4],
			serverAddr.IP.String())
	}

	// 5. Envoi de la requête
	body, err := encodeSockaddr(target)
	if err != nil {
		return err
	}

	// Type 4 doit être signé
	_, err = requestDataWithTimeout(serverAddr, 4, body, true, 3*time.Second)
	return err
}

// performHandshakeWithTimeout: handshake Hello/HelloReply avec timeout paramétrable.
func performHandshakeWithTimeout(addr *net.UDPAddr, timeout time.Duration) error {
	if CurrentPrivateKey == nil || CurrentName == "" {
		return fmt.Errorf("vous devez d'abord vous enregistrer (commande 'register')")
	}

	nameBytes := []byte(CurrentName)
	body := make([]byte, 4+len(nameBytes))
	binary.BigEndian.PutUint32(body[0:4], 0)
	copy(body[4:], nameBytes)

	_, err := requestDataWithTimeout(addr, 1, body, true, timeout)
	return err
}

// natTraversalPump envoie des pings en boucle.
// triggerServer : Si true, on envoie AUSSI la demande au serveur (Type 4).
//
//	Si false, on envoie QUE des Pings (Type 0) pour être discret.
func natTraversalPump(ctx context.Context, targetAddr *net.UDPAddr, triggerServer bool) {
	// CONFIGURATION
	baseDelay := 200 * time.Millisecond
	maxDelay := 3 * time.Second
	currentDelay := baseDelay

	// 1. Si on est le "Master" de la connexion (triggerServer=true), on réveille le serveur
	if triggerServer {
		go func() {
			_ = requestNatTraversalViaServer(targetAddr)
		}()
	}

	// 2. Dans tous les cas, on bombarde de Pings (pour ouvrir le port localement)
	sendPingToPeer(targetAddr)

	// 3. Boucle Exponentielle
	for {
		timer := time.NewTimer(currentDelay)

		select {
		case <-ctx.Done():
			timer.Stop()
			return

		case <-timer.C:
			// Action : On Ping pour percer le NAT (Tout le monde le fait)
			sendPingToPeer(targetAddr)

			// Rappel serveur (Seulement si on est autorisé à le faire)
			if triggerServer && currentDelay > 500*time.Millisecond {
				go func() {
					_ = requestNatTraversalViaServer(targetAddr)
				}()
			}

			// Calcul délai exponentiel
			currentDelay = currentDelay * 2
			if currentDelay > maxDelay {
				currentDelay = maxDelay
			}
		}
	}
}

// handshakeWithParallelNatTraversal modifiée pour accepter un booléen "useServer"
func handshakeWithParallelNatTraversal(parentCtx context.Context, targetAddr *net.UDPAddr, useServer bool) error {
	ctx, cancel := context.WithTimeout(parentCtx, 12*time.Second)
	defer cancel()

	// On lance le Pump avec l'option serveur activée ou désactivée
	go natTraversalPump(ctx, targetAddr, useServer)

	// Tentatives handshake (direct) : courtes et progressives
	timeouts := []time.Duration{
		100 * time.Millisecond,
		1000 * time.Millisecond,
		2000 * time.Millisecond,
		4000 * time.Millisecond,
	}

	var lastErr error
	for _, t := range timeouts {
		select {
		case <-ctx.Done():
			if parentCtx.Err() != nil {
				return fmt.Errorf("connexion annulée (réussie ailleurs)")
			}
			return fmt.Errorf("handshake timeout")
		default:
		}

		if err := performHandshakeWithTimeout(targetAddr, t); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}
	return lastErr
}

// ConnectToAny tente de se connecter à TOUTES les adresses en parallèle.
// Solution "Ping Silence" : On ping tout le monde, mais on n'appelle le serveur qu'une fois.
func ConnectToAny(targets []*net.UDPAddr) (*net.UDPAddr, error) {
	if len(targets) == 0 {
		return nil, fmt.Errorf("aucune adresse cible")
	}

	// 1. DÉTECTION ET TRI
	localAddr := UdpConn.LocalAddr().(*net.UDPAddr)
	amIStrictlyV4 := (localAddr.IP.To4() != nil && localAddr.IP.To16() == nil)

	var v4Targets []*net.UDPAddr
	var v6Targets []*net.UDPAddr

	for _, t := range targets {
		if t.IP.To4() != nil {
			v4Targets = append(v4Targets, t)
		} else {
			v6Targets = append(v6Targets, t)
		}
	}

	// 2. STRATÉGIE DE CONNEXION

	// --- PHASE 1 : Essai IPv6 (Si on est compatible) ---
	if !amIStrictlyV4 && len(v6Targets) > 0 {
		fmt.Printf("[Phase 1] Tentative prioritaire IPv6 (%d adresses)...\n", len(v6Targets))

		// On tente l'IPv6 avec un timeout court (2.5s) pour ne pas bloquer trop longtemps si ça ne marche pas
		winner, err := runRace(v6Targets, 2500*time.Millisecond)
		if err == nil {
			fmt.Println("✅ Succès en IPv6 !")
			return winner, nil
		}
		fmt.Printf("⚠️ Échec IPv6 (%v). Passage au Plan B...\n", err)
	}

	// --- PHASE 2 : Essai IPv4 (Repli) ---
	if len(v4Targets) > 0 {
		fmt.Printf("[Phase 2] Tentative de repli IPv4 (%d adresses)...\n", len(v4Targets))
		winner, err := runRace(v4Targets, 6*time.Second) // Timeout plus long pour le v4 (souvent plus lent)
		if err == nil {
			fmt.Println("✅ Succès en IPv4 !")
			return winner, nil
		}
		return nil, fmt.Errorf("échec IPv4 après repli: %v", err)
	}

	return nil, fmt.Errorf("aucune connexion possible (ni v6, ni v4)")
}

// runRace lance la course sur une liste spécifique d'adresses avec un timeout donné
func runRace(candidates []*net.UDPAddr, timeout time.Duration) (*net.UDPAddr, error) {
	winnerCh := make(chan *net.UDPAddr)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(len(candidates))

	// On ne trigger le serveur que pour la PREMIÈRE adresse de la liste (pour ne pas spammer)
	requestSent := false

	for _, addr := range candidates {
		triggerServer := false
		if !requestSent {
			triggerServer = true
			requestSent = true
		}

		go func(target *net.UDPAddr, useServer bool) {
			defer wg.Done()

			// --- AJOUT EXTENSION RELAIS ---
			// Si c'est la cible principale (useServer=true), on met toutes les chances de notre côté
			// en demandant aussi à nos voisins de relayer le message.
			if useServer {
				// 1. Récupérer la liste des voisins actifs (Thread-Safe)
				var activeNeighbors []*net.UDPAddr
				peerKeepAliveMutex.Lock()
				for key := range peerKeepAlive {
					// La clé est "IP:Port"
					if nAddr, err := net.ResolveUDPAddr("udp", key); err == nil {
						activeNeighbors = append(activeNeighbors, nAddr)
					}
				}
				peerKeepAliveMutex.Unlock()
				if len(activeNeighbors) > 0 {
					fmt.Printf("[DEBUG] J'ai %d voisins actifs pour relayer.\n", len(activeNeighbors))
				}
				// 2. Envoyer la demande de relais à chaque voisin
				for _, neighbor := range activeNeighbors {
					// On ne demande pas au serveur (si présent dans la liste), ni à la cible elle-même
					neighborName, known := peerNameForAddr(neighbor)

					// Si on le connait ET qu'il a dit "Je suis un relais" (Bit 0 à 1)
					if known && IsPeerRelay(neighborName) {
						go func(relay *net.UDPAddr) {
							_ = requestNatTraversalViaPeer(target, relay)
						}(neighbor)
					}
				}
			}
			// ------------------------------

			// On appelle le handshake habituel
			// Note: on passe 'ctx' qui contient le timeout de cette phase
			err := handshakeWithParallelNatTraversal(ctx, target, UseServerNAT)

			if err == nil {
				select {
				case winnerCh <- target:
				case <-ctx.Done():
				}
			}
		}(addr, triggerServer)
	}

	// Fermeture propre
	go func() {
		wg.Wait()
		close(winnerCh)
	}()

	select {
	case winner, ok := <-winnerCh:
		if !ok {
			return nil, fmt.Errorf("tous les candidats ont échoué")
		}
		return winner, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("timeout de la phase")
	}
}

// requestNatTraversalViaPeer demande à un voisin (relayNode) de transmettre notre demande à la cible.
func requestNatTraversalViaPeer(target *net.UDPAddr, relayNode *net.UDPAddr) error {
	// 1. On génère un ID aléatoire (comme dans sendPacket)
	randBuf := make([]byte, 4)
	rand.Read(randBuf)
	id := binary.BigEndian.Uint32(randBuf)

	// 2. On encode l'adresse de la CIBLE dans le corps du message
	// Format: [IP (4 ou 16)] [Port (2)]
	targetIP := target.IP
	body := make([]byte, len(targetIP)+2)
	copy(body[:len(targetIP)], targetIP)
	binary.BigEndian.PutUint16(body[len(targetIP):], uint16(target.Port))

	fmt.Printf("[Relais-Client] Demande d'aide envoyée à %s pour atteindre %s\n", relayNode.String(), target.String())

	// 3. On envoie le Type 4 au voisin.
	// Pas besoin de signature pour la requête (Type 4), mais le relais signera la réponse (Type 5).
	// On utilise 'sendPacket' qui est accessible car on est dans le même package 'src'.
	return sendPacket(relayNode, 4, id, body, false)
}
