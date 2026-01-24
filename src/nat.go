package src

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ConnectToAny tente de se connecter à TOUTES les adresses en parallèle.
// Respecte la spec: Phase 1 = tentative directe (IPv4+IPv6), Phase 2 = NAT traversal (si phase 1 échoue)
func ConnectToAny(targets []*net.UDPAddr) (*net.UDPAddr, error) {
	if len(targets) == 0 {
		return nil, fmt.Errorf("aucune adresse cible")
	}
	v4Targets, v6Targets, onlyV4 := splitTargetsByIPVersion(targets)
	if len(v4Targets) == 0 && len(v6Targets) == 0 {
		return nil, fmt.Errorf("aucune adresse candidate disponible")
	}
	if winner, err := runDirectPhase(v4Targets, v6Targets, onlyV4); err == nil {
		return winner, nil
	}
	return runNatPhase(v4Targets, v6Targets, onlyV4)
}

// splitTargetsByIPVersion sépare les adresses en IPv4 / IPv6 et détecte si on est strictement IPv4
func splitTargetsByIPVersion(targets []*net.UDPAddr) (v4Targets []*net.UDPAddr, v6Targets []*net.UDPAddr, onlyV4 bool) {
	localAddr := UdpConn.LocalAddr().(*net.UDPAddr)
	onlyV4 = (localAddr.IP.To4() != nil && localAddr.IP.To16() == nil)
	for _, t := range targets {
		if t.IP.To4() != nil {
			v4Targets = append(v4Targets, t)
		} else {
			v6Targets = append(v6Targets, t)
		}
	}
	return
}

// runDirectPhase lance la phase directe avec Happy Eyeballs (RFC 8305)
// IPv6 d'abord, puis IPv4 après 250ms si pas de réponse
func runDirectPhase(v4Targets, v6Targets []*net.UDPAddr, onlyV4 bool) (*net.UDPAddr, error) {
	if onlyV4 || len(v6Targets) == 0 {
		// Pas d'IPv6 disponible, lancer directement IPv4
		if len(v4Targets) == 0 {
			return nil, fmt.Errorf("pas de candidats pour la phase directe")
		}
		fmt.Printf("[Phase 1] Tentative directe (IPv4 uniquement: %d adresses)...\n", len(v4Targets))
		winner, err := runRaceDirectOnly(v4Targets, 5000*time.Millisecond)
		if err == nil {
			fmt.Println("✅ Succès connexion directe !")
			return winner, nil
		}
		fmt.Printf("⚠️  Connexion directe échouée (%v). Passage au NAT traversal...\n", err)
		return nil, err
	}

	// Happy Eyeballs: IPv6 prioritaire avec fallback IPv4 après 250ms
	fmt.Printf("[Phase 1] Happy Eyeballs (%d IPv6, %d IPv4)...\n", len(v6Targets), len(v4Targets))

	winnerCh := make(chan *net.UDPAddr, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5000*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup
	// 1. Lancer IPv6 immédiatement
	wg.Add(len(v6Targets))
	for _, addr := range v6Targets {
		go func(target *net.UDPAddr) {
			defer wg.Done()
			err := handshakeDirectOnly(ctx, target, 4*time.Second)
			if err == nil {
				select {
				case winnerCh <- target:
				case <-ctx.Done():
				}
			}
		}(addr)
	}
	// 2. Attendre 250ms avant de lancer IPv4 (Happy Eyeballs RFC 8305)
	if len(v4Targets) > 0 {
		time.AfterFunc(250*time.Millisecond, func() {
			select {
			case <-ctx.Done():
				return // IPv6 a déjà gagné ou timeout global
			default:
				wg.Add(len(v4Targets))
				for _, addr := range v4Targets {
					go func(target *net.UDPAddr) {
						defer wg.Done()
						err := handshakeDirectOnly(ctx, target, 4*time.Second)
						if err == nil {
							select {
							case winnerCh <- target:
							case <-ctx.Done():
							}
						}
					}(addr)
				}
			}
		})
	}

	// 3. Fermeture propre
	go func() {
		wg.Wait()
		close(winnerCh)
	}()

	// 4. Premier à répondre gagne
	select {
	case winner, ok := <-winnerCh:
		if !ok {
			fmt.Printf("⚠️  Connexion directe échouée. Passage au NAT traversal...\n")
			return nil, fmt.Errorf("tous les candidats directs ont échoué")
		}
		fmt.Println("✅ Succès connexion directe !")
		return winner, nil
	case <-ctx.Done():
		fmt.Printf("⚠️  Connexion directe échouée (timeout). Passage au NAT traversal...\n")
		return nil, fmt.Errorf("timeout de la phase directe")
	}
}

// runNatPhase lance la phase NAT traversal avec Happy Eyeballs (RFC 8305)
// IPv6 d'abord, puis IPv4 après 250ms si pas de réponse
func runNatPhase(v4Targets, v6Targets []*net.UDPAddr, onlyV4 bool) (*net.UDPAddr, error) {
	if onlyV4 || len(v6Targets) == 0 {
		// Pas d'IPv6 disponible, lancer directement IPv4
		if len(v4Targets) == 0 {
			return nil, fmt.Errorf("pas de candidats pour la phase NAT traversal")
		}
		fmt.Printf("[Phase 2] NAT traversal (IPv4 uniquement: %d adresses)...\n", len(v4Targets))
		winner, err := runRaceWithNatTraversal(v4Targets, 8*time.Second)
		if err == nil {
			fmt.Println("✅ Succès via NAT traversal !")
			return winner, nil
		}
		return nil, fmt.Errorf("NAT traversal échoué: %v", err)
	}
	// Happy Eyeballs: IPv6 prioritaire avec fallback IPv4 après 250ms
	fmt.Printf("[Phase 2] NAT traversal Happy Eyeballs (%d IPv6, %d IPv4)...\n", len(v6Targets), len(v4Targets))
	winnerCh := make(chan *net.UDPAddr, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	// 1. Lancer IPv6 immédiatement
	wg.Add(len(v6Targets))
	for _, addr := range v6Targets {
		go func(target *net.UDPAddr) {
			defer wg.Done()
			requestNatRelay(ctx, target)
			err := handshakeWithNatTraversal(ctx, target, 8*time.Second)
			if err == nil {
				select {
				case winnerCh <- target:
				case <-ctx.Done():
				}
			}
		}(addr)
	}
	// 2. Attendre 250ms avant de lancer IPv4 (Happy Eyeballs RFC 8305)
	if len(v4Targets) > 0 {
		time.AfterFunc(250*time.Millisecond, func() {
			select {
			case <-ctx.Done():
				return // IPv6 a déjà gagné ou timeout global
			default:
				wg.Add(len(v4Targets))
				for _, addr := range v4Targets {
					go func(target *net.UDPAddr) {
						defer wg.Done()
						requestNatRelay(ctx, target)
						err := handshakeWithNatTraversal(ctx, target, 8*time.Second)
						if err == nil {
							select {
							case winnerCh <- target:
							case <-ctx.Done():
							}
						}
					}(addr)
				}
			}
		})
	}
	// 3. Fermeture propre
	go func() {
		wg.Wait()
		close(winnerCh)
	}()
	// 4. Premier à répondre gagne
	select {
	case winner, ok := <-winnerCh:
		if !ok {
			return nil, fmt.Errorf("tous les candidats avec NAT traversal ont échoué")
		}
		fmt.Println("✅ Succès via NAT traversal !")
		return winner, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("NAT traversal échoué: timeout")
	}
}

// runRaceDirectOnly lance la course SANS NAT traversal (phase 1: handshake direct)
func runRaceDirectOnly(candidates []*net.UDPAddr, timeout time.Duration) (*net.UDPAddr, error) {
	winnerCh := make(chan *net.UDPAddr)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(len(candidates))
	for _, addr := range candidates {
		go func(target *net.UDPAddr) {
			defer wg.Done()
			// Phase 1 : tentative directe SANS NAT traversal
			err := handshakeDirectOnly(ctx, target, 4*time.Second)
			if err == nil {
				select {
				case winnerCh <- target:
				case <-ctx.Done():
				}
			}
		}(addr)
	}
	// Fermeture propre
	go func() {
		wg.Wait()
		close(winnerCh)
	}()
	select {
	case winner, ok := <-winnerCh:
		if !ok {
			return nil, fmt.Errorf("tous les candidats directs ont échoué")
		}
		return winner, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("timeout de la phase directe")
	}
}

// handshakeDirectOnly tente un handshake direct SANS NAT traversal
func handshakeDirectOnly(parentCtx context.Context, targetAddr *net.UDPAddr, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()
	// Tentatives handshake avec délais croissants (expo x2)
	var lastErr error
	for t := 100 * time.Millisecond; t <= 1600*time.Millisecond; t *= 2 {
		select {
		case <-ctx.Done():
			if parentCtx.Err() != nil {
				return fmt.Errorf("connexion annulée (réussie ailleurs)")
			}
			return fmt.Errorf("handshake direct timeout")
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

// runRaceWithNatTraversal lance la course AVEC NAT traversal (phase 2: avec serveur/relais)
func runRaceWithNatTraversal(candidates []*net.UDPAddr, timeout time.Duration) (*net.UDPAddr, error) {
	winnerCh := make(chan *net.UDPAddr)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(len(candidates))
	for _, addr := range candidates {
		go func(target *net.UDPAddr) {
			defer wg.Done()

			// Fallback aux relais après 1s (enregistre timer non-bloquant)
			requestNatRelay(ctx, target)

			// Stratégie NAT: pings + serveur central (via natTraversalPump) + handshakes
			err := handshakeWithNatTraversal(ctx, target, 8*time.Second)

			if err == nil {
				select {
				case winnerCh <- target:
				case <-ctx.Done():
				}
			}
		}(addr)
	}
	// Fermeture propre
	go func() {
		wg.Wait()
		close(winnerCh)
	}()
	select {
	case winner, ok := <-winnerCh:
		if !ok {
			return nil, fmt.Errorf("tous les candidats avec NAT traversal ont échoué")
		}
		return winner, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("timeout de la phase NAT traversal")
	}
}

// requestNatRelay sollicite les voisins relais après un petit délai.
func requestNatRelay(ctx context.Context, target *net.UDPAddr) {
	time.AfterFunc(1000*time.Millisecond, func() {
		// Si le contexte est annulé (connexion réussie ailleurs), on abandonne
		select {
		case <-ctx.Done():
			return
		default:
		}
		// Récupère la liste des voisins relais actifs
		var activeNeighbors []*net.UDPAddr
		peerKeepAliveMutex.Lock()
		for key := range peerKeepAlive {
			if nAddr, err := net.ResolveUDPAddr("udp", key); err == nil {
				activeNeighbors = append(activeNeighbors, nAddr)
			}
		}
		peerKeepAliveMutex.Unlock()
		if len(activeNeighbors) == 0 {
			return
		}
		// envoie demande Type 4 à chaque voisin relais
		var relayAddrs []string
		for _, neighbor := range activeNeighbors {
			neighborName, known := peerNameForAddr(neighbor)
			if known && IsPeerRelay(neighborName) {
				relayAddrs = append(relayAddrs, neighbor.String())
			}
		}
		if len(relayAddrs) > 0 {
			fmt.Printf("🔔 NAT Traversal: demande d'aide envoyée à %d pair(s) relais [%s] pour %s\n", len(relayAddrs), strings.Join(relayAddrs, ", "), target.String())
		}
		for _, neighbor := range activeNeighbors {
			neighborName, known := peerNameForAddr(neighbor)
			if known && IsPeerRelay(neighborName) {
				go func(relay *net.UDPAddr) {
					_ = requestNatTraversalViaPeer(target, relay)
				}(neighbor)
			}
		}
	})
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
	// 3. On envoie le Type 4 au voisin.
	// Pas besoin de signature pour la requête (Type 4), mais le relais signera la réponse (Type 5).
	// On utilise 'sendPacket' qui est accessible car on est dans le même package 'src'.
	return sendPacket(relayNode, 4, id, body, false)
}

// Envoie NatTraversalRequest (type 4) au serveur, signé, avec l'adresse de B dans le body
func requestNatTraversalViaServer(target *net.UDPAddr) error {
	if CurrentPrivateKey == nil || CurrentName == "" {
		return fmt.Errorf("NAT traversal impossible: pas enregistré (register)")
	}
	// On récupère le port et l'hôte du serveur
	host, portStr, err := net.SplitHostPort(ServerUDPAddr)
	if err != nil {
		return err
	}
	port, _ := strconv.Atoi(portStr)
	// On récupère TOUTES les IPs du serveur (v4 et v6)
	serverIPs, err := net.LookupIP(host)
	if err != nil {
		return err
	}
	// Cible v4 ou v6 ?
	targetIsV4 := (target.IP.To4() != nil)
	var serverAddr *net.UDPAddr
	// Choix de l'IP serveur adaptée à la cible
	for _, ip := range serverIPs {
		ipIsV4 := (ip.To4() != nil)
		if !targetIsV4 && !ipIsV4 { // Cible v6 -> On parle au serveur en v6
			serverAddr = &net.UDPAddr{IP: ip, Port: port}
			break
		}
		if targetIsV4 && ipIsV4 { // Cible v4 -> On parle au serveur en v4
			serverAddr = &net.UDPAddr{IP: ip, Port: port}
			break
		}
	}
	if serverAddr == nil { // Pas d'IP serveur adaptée trouvée, on prend la première
		serverAddr, _ = net.ResolveUDPAddr("udp", ServerUDPAddr)
		LogDebug("[NAT] Pas d'IP serveur correspondante trouvée, ip par défaut.\n")
	} else {
		LogDebug("[NAT] Cible %s detected. Envoi demande au serveur via %s\n",
			map[bool]string{true: "IPv4", false: "IPv6"}[targetIsV4],
			serverAddr.IP.String())
	}
	// Encodage de l'adresse cible dans le body
	body, err := encodeSockaddr(target)
	if err != nil {
		return err
	}
	fmt.Printf("🔔 NAT Traversal: demande d'aide envoyée au serveur central pour %s\n", target.String())
	// Type 4 doit être signé
	_, err = requestDataWithTimeout(serverAddr, 4, body, true, 3*time.Second)
	return err
}

// handshakeWithNatTraversal tente un handshake EN PARALLÈLE avec NAT traversal
// Lance natTraversalPump pour ouvrir le firewall + demander au serveur
func handshakeWithNatTraversal(parentCtx context.Context, targetAddr *net.UDPAddr, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()
	// Lance le pump NAT qui envoie pings + demande serveur
	go natTraversalPump(ctx, targetAddr, true)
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
			return fmt.Errorf("handshake with NAT traversal timeout")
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

// natTraversalPump envoie des pings en boucle.
// triggerServer : Si true, on envoie AUSSI la demande au serveur (Type 4).
//
//	Si false, on envoie QUE des Pings (Type 0) pour être discret.
func natTraversalPump(ctx context.Context, targetAddr *net.UDPAddr, triggerServer bool) {
	// CONFIGURATION
	baseDelay := 200 * time.Millisecond
	maxDelay := 3 * time.Second
	currentDelay := baseDelay
	// 1. Si on est le "Master" de la connexion (triggerServer=true) ET serveur activé, on réveille le serveur
	if triggerServer && UseServerNAT {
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
			// Rappel serveur (Seulement si on est autorisé à le faire ET serveur activé)
			if triggerServer && currentDelay > 500*time.Millisecond && UseServerNAT {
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
