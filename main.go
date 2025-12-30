package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// URL du serveur central (à adapter selon votre configuration)
const ServerURL = "https://jch.irif.fr:8443"
const ServerUDPAddr = "jch.irif.fr:8443"

// Variables globales pour gérer l'état et la connexion UDP
var udpConn *net.UDPConn
var currentPrivateKey *ecdsa.PrivateKey
var currentName string

// Base de données en mémoire pour le Merkle Tree : Hash (string) -> Data (bytes)
var database = make(map[string][]byte)
var dbMutex sync.RWMutex
var rootHash []byte

// Gestion des requêtes sortantes (pour le téléchargement)
type responsePacket struct {
	msgType uint8
	body    []byte

	// Pour les messages qui peuvent être signés (HelloReply, RootReply, NoDatum, etc.)
	signed     bool
	signature  []byte // 64 bytes si présent
	signedData []byte // bytes 0..(7+Length-1) => header+body (ce que la signature couvre)

	from *net.UDPAddr
}

var pendingRequests = make(map[uint32]chan responsePacket)
var pendingMutex sync.Mutex

// Mode debug
var debugMode = false

// Gestion du rafraîchissement automatique (Keep-Alive)
var keepAliveStop chan struct{}
var keepAliveMutex sync.Mutex

var peerKeepAlive = make(map[string]chan struct{})
var peerKeepAliveMutex sync.Mutex

// Associe une adresse UDP "ip:port" à un nom de pair appris via Hello (utile pour vérifier signatures type 5)
var addrToPeerName = make(map[string]string)
var addrToPeerMutex sync.RWMutex

// --- CONGESTION CONTROL (Extension) ---
type CongestionControl struct {
	mu       sync.Mutex
	cwnd     float64 // Fenêtre de congestion
	ssthresh float64 // Seuil Slow Start
}

var ccMap = make(map[string]*CongestionControl)
var ccMutex sync.Mutex

func main() {
	reader := bufio.NewReader(os.Stdin)

	fmt.Println("Client P2P démarré.")
	fmt.Println("Commandes disponibles :")
	fmt.Println("  peers           : Lister les pairs connus du serveur")
	fmt.Println("  register <nom>  : S'enregistrer (envoie la clé publique)")
	fmt.Println("  share <dossier> : Indexer et partager un dossier local")
	fmt.Println("  download <nom> [remote] <dest> : Télécharger (utiliser \"\" pour les espaces)")
	fmt.Println("  list            : Afficher les fichiers indexés localement")
	fmt.Println("  ls <nom>        : Lister les fichiers d'un pair distant")
	fmt.Println("  debug           : Activer/Désactiver le mode debug")
	fmt.Println("  help            : Afficher cette aide")
	fmt.Println("  exit            : Quitter")

	// Démarrer l'écoute UDP sur un port aléatoire
	var err error
	udpConn, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("0.0.0.0"), Port: 0})
	if err != nil {
		fmt.Printf("Erreur démarrage UDP: %v\n", err)
		return
	}
	fmt.Printf("Écoute UDP sur %s\n", udpConn.LocalAddr().String())
	go handleUDP() // Goroutine pour gérer les messages entrants (Hello du serveur)

	for {
		fmt.Print("> ")
		input, err := reader.ReadString('\n')
		if err != nil {
			break // Fin de fichier (Ctrl+D)
		}

		input = strings.TrimSpace(input)
		parts := parseCommandLine(input)
		if len(parts) == 0 {
			continue
		}

		command := parts[0]

		switch command {
		case "peers":
			peers, err := getPeerList()
			if err != nil {
				fmt.Printf("Erreur : %v\n", err)
			} else {
				fmt.Println("Liste des pairs :")
				for _, p := range peers {
					if p == "" {
						continue
					}
					fmt.Printf("\n--- Pair : %s ---\n", p)

					// Récupérer et afficher la clé publique
					key, err := getPeerKey(p)
					if err != nil {
						fmt.Printf("  Clé      : [Erreur] %v\n", err)
					} else {
						fmt.Printf("  Clé      : %x\n", key)
					}

					// Récupérer et afficher les adresses
					addrs, err := getPeerAddresses(p)
					if err != nil {
						fmt.Printf("  Adresses : [Erreur] %v\n", err)
					} else {
						fmt.Printf("  Adresses : %v\n", addrs)
					}
				}
			}
		case "register":
			if len(parts) < 2 {
				fmt.Println("Usage: register <nom>")
				continue
			}
			name := strings.Join(parts[1:], " ")

			// 1. Générer la paire de clés ECDSA
			privateKey, err := generatePrivateKey()
			if err != nil {
				fmt.Printf("Erreur de génération de clé : %v\n", err)
				continue
			}

			// 2. Extraire et formater la clé publique en 64 octets
			publicKey := privateKey.Public().(*ecdsa.PublicKey)
			formattedKey := encodePublicKey(publicKey)

			// 3. S'enregistrer auprès du serveur
			err = registerKey(name, formattedKey)
			if err != nil {
				fmt.Printf("Erreur d'enregistrement : %v\n", err)
			} else {
				fmt.Printf("Succès : Clé publique enregistrée pour '%s'.\n", name)

				// Mise à jour de l'état global pour le handler UDP
				currentPrivateKey = privateKey
				currentName = name

				// 4. Envoyer le Hello UDP au serveur pour enregistrer l'IP
				sendHelloToServer(name, privateKey)

				// 5. Vérification automatique (Test NAT/Box)
				fmt.Println("Vérification de la visibilité par le serveur (attente 2s)...")
				time.Sleep(2 * time.Second) // Laisser le temps au serveur de répondre Hello et à nous de répondre HelloReply

				addrs, err := getPeerAddresses(name)
				if err != nil || len(addrs) == 0 {
					fmt.Println("/!\\ ÉCHEC : Le serveur ne publie pas votre adresse IP.")
					fmt.Println("    Cause : Votre Box ou Pare-feu bloque probablement le 'Hello' du serveur.")
				} else {
					fmt.Printf("SUCCÈS ! Le serveur vous voit avec l'adresse : %v\n", addrs)
					fmt.Println("    (Si cette IP est différente de votre IP locale, le NAT traversal fonctionne).")
				}

				// 6. Lancer le rafraîchissement automatique (Keep-Alive)
				keepAliveMutex.Lock()
				if keepAliveStop != nil {
					close(keepAliveStop) // Arrêter l'ancien ticker si on se ré-enregistre
				}
				keepAliveStop = make(chan struct{})
				go func(name string, key []byte, priv *ecdsa.PrivateKey, stop <-chan struct{}) {
					udpTicker := time.NewTicker(2 * time.Minute)   // < 4 min (keep NAT mapping)
					httpTicker := time.NewTicker(25 * time.Minute) // avant expiration 30 min
					defer udpTicker.Stop()
					defer httpTicker.Stop()

					for {
						select {
						case <-udpTicker.C:
							sendPingToServer()

						case <-httpTicker.C:
							logDebug("[Auto-Refresh] Rafraîchissement de l'enregistrement pour %s...\n", name)
							_ = registerKey(name, key)
							sendHelloToServer(name, priv)

						case <-stop:
							return
						}
					}
				}(name, formattedKey, privateKey, keepAliveStop)

				keepAliveMutex.Unlock()
			}
		case "share":
			if len(parts) < 2 {
				fmt.Println("Usage: share <chemin_dossier>")
				continue
			}
			path := strings.Join(parts[1:], " ")
			fmt.Printf("Indexation de '%s' en cours...\n", path)
			hash, err := indexDirectory(path)
			if err != nil {
				fmt.Printf("Erreur d'indexation : %v\n", err)
			} else {
				rootHash = hash
				fmt.Printf("Succès ! Dossier partagé.\nRoot Hash : %x\n", rootHash)
			}
		case "download":
			if len(parts) < 3 {
				fmt.Println("Usage: download <nom_pair> [chemin_distant] <destination>")
				continue
			}
			peerName := parts[1]
			var remotePath, localDest string

			if len(parts) == 3 {
				// Téléchargement complet : download <peer> <dest>
				localDest = parts[2]
				fmt.Printf("Téléchargement complet de %s vers %s...\n", peerName, localDest)
				err = startDownload(peerName, "", localDest)
			} else {
				// Téléchargement partiel : download <peer> <remote> <dest>
				remotePath = parts[2]
				localDest = parts[3]
				fmt.Printf("Téléchargement de '%s' depuis %s vers %s...\n", remotePath, peerName, localDest)
				err = startDownload(peerName, remotePath, localDest)
			}

			if err != nil {
				fmt.Printf("Erreur de téléchargement : %v\n", err)
			}
		case "list":
			if rootHash == nil {
				fmt.Println("Aucun dossier partagé. Utilisez 'share <dossier>' d'abord.")
				continue
			}
			fmt.Println("Contenu du dossier partagé :")
			printMerkleTree(rootHash, "")
		case "ls":
			if len(parts) < 2 {
				fmt.Println("Usage: ls <nom_pair>")
				continue
			}
			peerName := strings.Join(parts[1:], " ")
			fmt.Printf("Récupération de la liste des fichiers de %s...\n", peerName)
			err := listRemoteFiles(peerName)
			if err != nil {
				fmt.Printf("Erreur : %v\n", err)
			}
		case "debug":
			debugMode = !debugMode
			if debugMode {
				fmt.Println("Mode debug ACTIVÉ.")
			} else {
				fmt.Println("Mode debug DÉSACTIVÉ.")
			}
		case "help":
			fmt.Println("Commandes disponibles :")
			fmt.Println("  peers           : Lister les pairs connus du serveur")
			fmt.Println("  register <nom>  : S'enregistrer (envoie la clé publique)")
			fmt.Println("  share <dossier> : Indexer et partager un dossier local")
			fmt.Println("  download <nom> [remote] <dest> : Télécharger un fichier ou dossier")
			fmt.Println("  list            : Afficher les fichiers indexés localement")
			fmt.Println("  ls <nom>        : Lister les fichiers d'un pair distant")
			fmt.Println("  debug           : Activer/Désactiver le mode debug")
			fmt.Println("  help            : Afficher cette aide")
			fmt.Println("  exit            : Quitter")
		case "exit", "quit":
			return
		default:
			fmt.Println("Commande inconnue.")
		}
	}
}

// --- FONCTIONS AUXILIAIRES ---

// logDebug affiche un message seulement si le mode debug est activé
func logDebug(format string, v ...interface{}) {
	if debugMode {
		fmt.Printf(format, v...)
	}
}

// registerKey envoie la requête PUT pour enregistrer la clé publique
func registerKey(name string, key []byte) error {
	url := fmt.Sprintf("%s/peers/%s/key", ServerURL, name)
	req, err := http.NewRequest("PUT", url, bytes.NewBuffer(key))
	if err != nil {
		return err
	}
	// Le type de contenu n'est pas strictement spécifié en JSON, c'est du binaire brut
	req.Header.Set("Content-Type", "application/octet-stream")

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("statut inattendu du serveur : %s", resp.Status)
	}
	return nil
}

// downloadBigNodeParallel télécharge les enfants d'un nœud Big en parallèle (Sliding Window + Congestion Control)
func downloadBigNodeParallel(addr *net.UDPAddr, content []byte, path string) error {
	cc := getCC(addr.String())

	// Découpage des hashs enfants
	var childHashes [][]byte
	for i := 0; i < len(content); i += 32 {
		childHashes = append(childHashes, content[i:i+32])
	}

	total := len(childHashes)
	type result struct {
		idx  int
		data []byte
		err  error
	}
	resCh := make(chan result, total)

	// Gestion de la fenêtre glissante
	inflight := 0
	nextToSend := 0

	cond := sync.NewCond(&sync.Mutex{})

	// Goroutine "Sender"
	go func() {
		for nextToSend < total {
			cond.L.Lock()

			cc.mu.Lock()
			winSize := int(cc.cwnd)
			cc.mu.Unlock()
			if winSize < 1 {
				winSize = 1
			}

			for inflight >= winSize {
				cond.Wait()
				cc.mu.Lock()
				winSize = int(cc.cwnd)
				cc.mu.Unlock()
				if winSize < 1 {
					winSize = 1
				}
			}

			inflight++
			idx := nextToSend
			hash := childHashes[idx]
			nextToSend++
			cond.L.Unlock()

			go func(i int, h []byte) {
				// Téléchargement (Chunk ou structure Big)
				data, err := requestData(addr, 3, h, false)

				cc.mu.Lock()
				if err == nil {
					// ACK : Additive Increase / Slow Start
					if cc.cwnd < cc.ssthresh {
						cc.cwnd += 1.0
					} else {
						cc.cwnd += 1.0 / cc.cwnd
					}
				} else {
					// Timeout : Multiplicative Decrease
					cc.ssthresh = math.Max(cc.cwnd/2.0, 1.0)
					cc.cwnd = 1.0
				}
				cc.mu.Unlock()

				cond.L.Lock()
				inflight--
				cond.Signal()
				cond.L.Unlock()

				resCh <- result{idx: i, data: data, err: err}
			}(idx, hash)
		}
	}()

	// Boucle "Receiver" (Thread principal) : Réordonnancement et écriture
	buffer := make(map[int][]byte)
	nextToProcess := 0

	for nextToProcess < total {
		res := <-resCh
		if res.err != nil {
			return res.err // Arrêt brutal en cas d'erreur (simplification)
		}
		buffer[res.idx] = res.data

		// Traiter tout ce qui est consécutif et prêt
		for {
			data, ok := buffer[nextToProcess]
			if !ok {
				break
			}
			delete(buffer, nextToProcess)

			// Analyse du type pour écriture
			if len(data) > 0 {
				nodeType := data[0]
				switch nodeType {
				case 0: // Chunk
					// On ouvre en Append car c'est une écriture séquentielle gérée par le Receiver
					f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
					if err != nil {
						return err
					}
					f.Write(data[1:])
					f.Close()
				case 2: // Big (Récursif)
					// Pour un Big imbriqué, on doit relancer la logique (séquentielle ici pour l'écriture)
					if err := downloadBigNodeParallel(addr, data[1:], path); err != nil {
						return err
					}
				}
			}
			nextToProcess++
		}
	}
	return nil
}

// --- LISTING DISTANT (CLIENT) ---

// listRemoteFiles récupère le root hash et lance l'affichage distant
func listRemoteFiles(peerName string) error {
	addrs, err := getPeerAddresses(peerName)
	if err != nil || len(addrs) == 0 {
		return fmt.Errorf("impossible de trouver l'adresse de %s", peerName)
	}

	var targetAddr *net.UDPAddr
	var lastErr error

	// Résoudre et trier les adresses pour privilégier IPv4
	var targets []*net.UDPAddr
	for _, addrStr := range addrs {
		if resolved, err := net.ResolveUDPAddr("udp", addrStr); err == nil {
			targets = append(targets, resolved)
		}
	}
	sort.Slice(targets, func(i, j int) bool {
		return targets[i].IP.To4() != nil && targets[j].IP.To4() == nil
	})

	for _, resolved := range targets {
		fmt.Printf("Tentative de connexion vers %s...\n", resolved)
		if err := handshakeWithParallelNatTraversal(resolved); err == nil {
			targetAddr = resolved
			break
		}
		lastErr = err
	}
	if targetAddr == nil {
		return fmt.Errorf("échec de connexion (toutes les adresses ont échoué): %v", lastErr)
	}

	// Demander le Root Hash
	rootHash, err := requestData(targetAddr, 2, nil, false)
	if err != nil {
		return fmt.Errorf("échec RootRequest: %v", err)
	}
	if len(rootHash) != 32 {
		return fmt.Errorf("RootHash invalide")
	}

	fmt.Printf("Root Hash: %x\n", rootHash)
	return fetchAndPrintMerkleTree(targetAddr, rootHash, "")
}

// fetchAndPrintMerkleTree télécharge un nœud et l'affiche (récursif)
func fetchAndPrintMerkleTree(addr *net.UDPAddr, hash []byte, indent string) error {
	data, err := requestData(addr, 3, hash, false)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}

	nodeType := data[0]
	content := data[1:]

	switch nodeType {
	case 0: // Chunk
		fmt.Printf("%s[Fichier (Chunk)]\n", indent)
	case 1: // Directory
		if len(content) == 0 {
			fmt.Printf("%s(Dossier vide)\n", indent)
			return nil
		}
		entrySize := 64
		for i := 0; i < len(content); i += entrySize {
			if i+entrySize > len(content) {
				break
			}
			nameBytes := content[i : i+32]
			childHash := content[i+32 : i+64]
			name := string(bytes.TrimRight(nameBytes, "\x00"))

			fmt.Printf("%s- %s", indent, name)

			// On doit récupérer l'enfant pour savoir si c'est un dossier (Type 1 ou 3)
			childData, err := requestData(addr, 3, childHash, false)
			if err == nil && len(childData) > 0 && (childData[0] == 1 || childData[0] == 3) {
				fmt.Println("/")
				// Appel récursif (note: on re-télécharge ici pour simplifier la logique, optimisation possible)
				if err := fetchAndPrintMerkleTree(addr, childHash, indent+"  "); err != nil {
					fmt.Printf("%s  [Erreur lecture sous-dossier: %v]\n", indent, err)
				}
			} else {
				fmt.Println("")
			}
		}
	case 2: // Big
		fmt.Printf("%s[Fichier (Big)]\n", indent)
	case 3: // BigDirectory
		for i := 0; i < len(content); i += 32 {
			if i+32 > len(content) {
				break
			}
			if err := fetchAndPrintMerkleTree(addr, content[i:i+32], indent); err != nil {
				fmt.Printf("%s[Erreur lecture partie dossier: %v]\n", indent, err)
			}
		}
	default:
		fmt.Printf("%s[Type inconnu: %d]\n", indent, nodeType)
	}
	return nil
}

// printMerkleTree affiche récursivement la structure du dossier partagé
func printMerkleTree(hash []byte, indent string) {
	dbMutex.RLock()
	data, exists := database[string(hash)]
	dbMutex.RUnlock()

	if !exists || len(data) == 0 {
		return
	}

	nodeType := data[0]
	content := data[1:]

	switch nodeType {
	case 1: // Directory
		entrySize := 64
		for i := 0; i < len(content); i += entrySize {
			if i+entrySize > len(content) {
				break
			}
			nameBytes := content[i : i+32]
			childHash := content[i+32 : i+64]
			name := string(bytes.TrimRight(nameBytes, "\x00"))

			fmt.Printf("%s- %s", indent, name)

			// Vérifier si l'enfant est un dossier pour l'affichage
			dbMutex.RLock()
			childData, childExists := database[string(childHash)]
			dbMutex.RUnlock()

			if childExists && len(childData) > 0 && (childData[0] == 1 || childData[0] == 3) {
				fmt.Println("/")
				printMerkleTree(childHash, indent+"  ")
			} else {
				fmt.Println("")
			}
		}
	case 3: // BigDirectory
		for i := 0; i < len(content); i += 32 {
			if i+32 > len(content) {
				break
			}
			printMerkleTree(content[i:i+32], indent)
		}
	}
}

// getPeerList envoie une requête GET pour obtenir les noms des pairs [cite: 35]
func getPeerList() ([]string, error) {
	resp, err := http.Get(ServerURL + "/peers/")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("statut inattendu : %s", resp.Status)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	// La réponse est une liste de noms, un par ligne
	content := string(body)
	peers := strings.Split(content, "\n")
	return peers, nil
}

// getPeerKey récupère la clé brute de 64 octets d'un pair [cite: 42]
func getPeerKey(name string) ([]byte, error) {
	url := fmt.Sprintf("%s/peers/%s/key", ServerURL, name)
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("statut inattendu : %s", resp.Status)
	}

	return io.ReadAll(resp.Body)
}

// getPeerAddresses récupère les adresses IP:Port d'un pair [cite: 45]
func getPeerAddresses(name string) ([]string, error) {
	url := fmt.Sprintf("%s/peers/%s/addresses", ServerURL, name)
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("statut inattendu : %s", resp.Status)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	// La réponse est une liste d'adresses, une par ligne
	content := string(body)
	// Filtrer les lignes vides éventuelles
	rawLines := strings.Split(content, "\n")
	var addresses []string
	for _, line := range rawLines {
		if strings.TrimSpace(line) != "" {
			addresses = append(addresses, line)
		}
	}
	return addresses, nil
}

// --- FONCTIONS P2P UDP ---

// sendHelloToServer envoie un message Hello (Type 1) au serveur
func sendHelloToServer(name string, key *ecdsa.PrivateKey) {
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
		if _, err := udpConn.WriteToUDP(packet, serverAddr); err != nil {
			logDebug("Echec envoi Hello vers %s: %v\n", serverAddr, err)
		} else {
			fmt.Printf("Message Hello UDP envoyé au serveur (%s).\n", serverAddr)
		}
	}
}

// handleUDP écoute les paquets entrants et répond aux Hello du serveur
func handleUDP() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			fmt.Printf("Erreur lecture UDP: %v\n", err)
			continue
		}
		logDebug("[DEBUG] Reçu %d octets de %s\n", n, addr)
		logDebug("[DEBUG] Hex: %x\n", buf[:n])

		// Analyse minimale du header (7 octets)
		// Id (4) | Type (1) | Length (2)
		if n < 7 {
			logDebug("[DEBUG] Paquet ignoré (trop court)\n")
			continue
		}
		msgType := buf[4]
		msgLen := binary.BigEndian.Uint16(buf[5:7])
		id := binary.BigEndian.Uint32(buf[0:4])
		logDebug("[DEBUG] Header analysé : ID=%d, Type=%d, Length=%d\n", id, msgType, msgLen)

		// --- GESTION DES RÉPONSES (Pour le téléchargement / handshake) ---
		// Les réponses sont de type >= 128 (Ok=128, HelloReply=130, RootReply=131, Datum=132, NoDatum=133, Error=129).
		if msgType >= 128 {
			pendingMutex.Lock()
			ch, exists := pendingRequests[id]
			pendingMutex.Unlock()

			if exists {
				if n < int(7+msgLen) {
					logDebug("[DEBUG] paquet réponse tronqué: n=%d msgLen=%d\n", n, msgLen)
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
			sendPacket(addr, 128, id, nil, false)
			continue
		}

		// Type 2 : RootRequest (Demande du hash racine)
		if msgType == 2 {
			fmt.Printf("[P2P] Reçu RootRequest de %s\n", addr)
			if currentPrivateKey == nil {
				fmt.Println("  /!\\ Impossible de répondre : Clé privée manquante (faites 'register').")
				continue
			}
			if rootHash != nil {
				// Réponse : RootReply (131), Signé, Body = RootHash (32 bytes)
				sendPacket(addr, 131, id, rootHash, true)
			} else {
				fmt.Println("  /!\\ Impossible de répondre : Aucun dossier partagé (faites 'share').")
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

		// Type 5 : NatTraversalRequest2 (doit être signé, sinon DROP)
		if msgType == 5 {
			// Vérifier que la signature est présente
			if n < int(7+msgLen+64) {
				logDebug("[NAT] NatTraversalRequest2 drop: pas de signature (n=%d msgLen=%d)\n", n, msgLen)
				continue
			}

			// Vérifier longueur body = 6 (IPv4) ou 18 (IPv6)
			if msgLen != 6 && msgLen != 18 {
				logDebug("[NAT] NatTraversalRequest2 drop: taille body invalide (%d)\n", msgLen)
				continue
			}

			// Récupérer le nom du peer émetteur pour vérifier la signature
			senderName, ok := peerNameForAddr(addr)
			if !ok {
				// On ne peut pas vérifier => DROP (conforme "should be dropped if not correctly signed")
				logDebug("[NAT] NatTraversalRequest2 drop: sender inconnu pour %s\n", addr.String())
				continue
			}

			// Copie défensive des bytes à vérifier/signature
			dataToVerify := make([]byte, 7+msgLen)
			copy(dataToVerify, buf[:7+msgLen])
			signature := make([]byte, 64)
			copy(signature, buf[7+msgLen:7+msgLen+64])

			// Obtenir clé publique du sender et vérifier signature
			keyBytes, err := getPeerKey(senderName)
			if err != nil {
				logDebug("[NAT] NatTraversalRequest2 drop: impossible getPeerKey(%s): %v\n", senderName, err)
				continue
			}
			pubKey := decodePublicKey(keyBytes)
			if pubKey == nil || !verifySignature(dataToVerify, signature, pubKey) {
				logDebug("[NAT] NatTraversalRequest2 drop: signature invalide (sender=%s, addr=%s)\n", senderName, addr.String())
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

			logDebug("[NAT] NatTraversalRequest2 OK. Envoi Ping à %s\n", targetAddr)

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
			fmt.Printf("/!\\ ERREUR REÇUE DU SERVEUR : %s\n", errMsg)
		}

		// Si on reçoit un Hello (Type 1), on doit répondre HelloReply (Type 130)
		// C'est l'étape de vérification du serveur
		// Si on reçoit un Hello (Type 1), on doit répondre HelloReply (Type 130)
		if msgType == 1 {
			logDebug("[DEBUG] Type HELLO détecté. Tentative de réponse...\n")

			// Hello signé doit contenir : header(7) + body(msgLen) + signature(64)
			if n < int(7+msgLen+64) {
				logDebug("[DEBUG] Hello drop: trop court pour contenir la signature\n")
				continue
			}
			if msgLen <= 4 {
				logDebug("[DEBUG] Hello drop: body trop court (pas de Name)\n")
				continue
			}

			// Body = Extensions(4) + Name(...)
			body := buf[7 : 7+msgLen]
			senderName, err := parseHelloNameFromBody(body)
			if err != nil || senderName == "" {
				logDebug("[DEBUG] Hello drop: nom invalide\n")
				continue
			}

			// Récupérer clé via serveur et vérifier (obligatoire)
			keyBytes, err := getPeerKey(senderName)
			if err != nil {
				logDebug("[DEBUG] Hello drop: impossible getPeerKey(%s): %v\n", senderName, err)
				continue
			}
			pubKey := decodePublicKey(keyBytes)
			if pubKey == nil {
				logDebug("[DEBUG] Hello drop: clé publique invalide (%s)\n", senderName)
				continue
			}

			dataToVerify := make([]byte, 7+msgLen)
			copy(dataToVerify, buf[:7+msgLen])

			signature := make([]byte, 64)
			copy(signature, buf[7+msgLen:7+msgLen+64])

			if !verifySignature(dataToVerify, signature, pubKey) {
				logDebug("[DEBUG] Hello drop: signature invalide (%s)\n", senderName)
				continue
			}

			// Signature OK => apprendre l'association
			rememberPeerNameForAddr(addr, senderName)

			// Répondre HelloReply (130) signé
			if currentPrivateKey == nil || currentName == "" {
				logDebug("[DEBUG] Impossible de répondre HelloReply: pas enregistré (register).\n")
				continue
			}

			reply := makeHelloPacket(130, currentName, currentPrivateKey, id)
			if _, err := udpConn.WriteToUDP(reply, addr); err != nil {
				logDebug("[DEBUG] Erreur envoi HelloReply vers %s: %v\n", addr, err)
				continue
			}
			logDebug("[DEBUG] HelloReply envoyé à %s\n", addr)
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
	binary.BigEndian.PutUint32(buf[7:11], 0)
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
		if currentPrivateKey == nil {
			logDebug("[DEBUG] sendPacket: signature requise mais pas de clé privée\n")
			return fmt.Errorf("signature requise mais pas de clé privée")
		}
		sig, err := signMessage(buf[:7+bodyLen], currentPrivateKey) // signature sur header+body [file:1]
		if err != nil {
			logDebug("[DEBUG] sendPacket: erreur signature: %v\n", err)
			return err
		}
		copy(buf[7+bodyLen:], sig)
	}

	// Affiche l'envoi même sans debug pour tracer les tentatives
	if msgType == 1 { // Hello
		fmt.Printf("Envoi Hello vers %s\n", addr.String())
	}

	if _, err := udpConn.WriteToUDP(buf, addr); err != nil {
		logDebug("[DEBUG] sendPacket: WriteToUDP error: %v\n", err)
		return err
	}
	return nil
}

// --- FONCTIONS CRYPTO (Annexe A.1) ---

func generatePrivateKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func encodePublicKey(key *ecdsa.PublicKey) []byte {
	formatted := make([]byte, 64)
	key.X.FillBytes(formatted[:32])
	key.Y.FillBytes(formatted[32:])
	return formatted
}

func decodePublicKey(data []byte) *ecdsa.PublicKey {
	if len(data) != 64 {
		return nil
	}
	var x, y big.Int
	x.SetBytes(data[:32])
	y.SetBytes(data[32:])
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     &x,
		Y:     &y,
	}
}

func signMessage(data []byte, key *ecdsa.PrivateKey) ([]byte, error) {
	hashed := sha256.Sum256(data)
	r, s, err := ecdsa.Sign(rand.Reader, key, hashed[:])
	if err != nil {
		return nil, err
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return signature, nil
}

func verifySignature(data []byte, signature []byte, key *ecdsa.PublicKey) bool {
	if len(signature) != 64 {
		return false
	}
	var r, s big.Int
	r.SetBytes(signature[:32])
	s.SetBytes(signature[32:])
	hashed := sha256.Sum256(data)
	return ecdsa.Verify(key, hashed[:], &r, &s)
}

// --- MERKLE TREE & INDEXATION ---

// storeNode stocke un bloc de données dans la base globale et retourne son hash
func storeNode(data []byte) []byte {
	h := sha256.Sum256(data)
	hash := h[:]

	dbMutex.Lock()
	database[string(hash)] = data
	dbMutex.Unlock()

	return hash
}

// indexDirectory lance l'indexation récursive
func indexDirectory(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("le chemin n'est pas un dossier")
	}
	return processDirectory(path)
}

// processDirectory traite un dossier : crée les nœuds Directory (Type 1) et BigDirectory (Type 3)
func processDirectory(dirPath string) ([]byte, error) {
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return nil, err
	}

	// Structure temporaire pour trier les entrées
	type entryInfo struct {
		name string
		hash []byte
	}
	var dirEntries []entryInfo

	for _, entry := range entries {
		subPath := filepath.Join(dirPath, entry.Name())
		var h []byte
		var err error

		if entry.IsDir() {
			h, err = processDirectory(subPath)
		} else {
			h, err = processFile(subPath)
		}
		if err != nil {
			fmt.Printf("Warning: impossible de lire %s: %v\n", subPath, err)
			continue
		}
		dirEntries = append(dirEntries, entryInfo{name: entry.Name(), hash: h})
	}

	// Tri alphabétique pour garantir le même hash partout
	sort.Slice(dirEntries, func(i, j int) bool {
		return dirEntries[i].name < dirEntries[j].name
	})

	// Création des nœuds Directory (Type 1) - Max 16 entrées par nœud
	var chunkHashes [][]byte
	for i := 0; i < len(dirEntries); i += 16 {
		end := i + 16
		if end > len(dirEntries) {
			end = len(dirEntries)
		}

		// Construction du corps du nœud Directory
		// Type (1) + N * (32 bytes name + 32 bytes hash)
		nodeData := new(bytes.Buffer)
		nodeData.WriteByte(1) // Type 1 = Directory

		for _, e := range dirEntries[i:end] {
			// Nom sur 32 octets (tronqué ou paddé)
			nameBytes := make([]byte, 32)
			copy(nameBytes, []byte(e.name))
			nodeData.Write(nameBytes)
			nodeData.Write(e.hash)
		}
		chunkHashes = append(chunkHashes, storeNode(nodeData.Bytes()))
	}

	// Si on a plusieurs nœuds Directory, on les regroupe dans des BigDirectory (Type 3)
	return buildMerkleTree(chunkHashes, 3)
}

// processFile traite un fichier : crée les nœuds Chunk (Type 0) et Big (Type 2)
func processFile(filePath string) ([]byte, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var chunkHashes [][]byte
	buf := make([]byte, 1024) // Max 1024 bytes par chunk

	for {
		n, err := f.Read(buf)
		if n > 0 {
			// Création nœud Chunk (Type 0)
			data := make([]byte, 1+n)
			data[0] = 0 // Type 0 = Chunk
			copy(data[1:], buf[:n])
			chunkHashes = append(chunkHashes, storeNode(data))
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}

	// Cas fichier vide
	if len(chunkHashes) == 0 {
		return storeNode([]byte{0}), nil
	}

	// Regroupement dans des nœuds Big (Type 2)
	return buildMerkleTree(chunkHashes, 2)
}

// buildMerkleTree construit l'arbre récursivement pour Big (type 2) ou BigDirectory (type 3)
func buildMerkleTree(hashes [][]byte, nodeType byte) ([]byte, error) {
	if len(hashes) == 1 {
		return hashes[0], nil
	}

	var nextLevelHashes [][]byte
	// Regrouper par 32 (max children pour Big/BigDirectory)
	for i := 0; i < len(hashes); i += 32 {
		end := i + 32
		if end > len(hashes) {
			end = len(hashes)
		}
		nodeData := new(bytes.Buffer)
		nodeData.WriteByte(nodeType) // Type 2 ou 3
		for _, h := range hashes[i:end] {
			nodeData.Write(h)
		}
		nextLevelHashes = append(nextLevelHashes, storeNode(nodeData.Bytes()))
	}

	return buildMerkleTree(nextLevelHashes, nodeType)
}

// --- TÉLÉCHARGEMENT (CLIENT) ---

// startDownload orchestre le téléchargement depuis un pair
func startDownload(peerName, remotePath, destPath string) error {
	// 1) Adresse du pair
	addrs, err := getPeerAddresses(peerName)
	if err != nil || len(addrs) == 0 {
		return fmt.Errorf("impossible de trouver l'adresse de %s", peerName)
	}

	var targetAddr *net.UDPAddr
	var lastErr error

	// Résoudre et trier les adresses pour privilégier IPv4
	var targets []*net.UDPAddr
	for _, addrStr := range addrs {
		if resolved, err := net.ResolveUDPAddr("udp", addrStr); err == nil {
			targets = append(targets, resolved)
		}
	}
	sort.Slice(targets, func(i, j int) bool {
		return targets[i].IP.To4() != nil && targets[j].IP.To4() == nil
	})

	for _, resolved := range targets {
		fmt.Printf("Tentative de connexion vers %s...\n", resolved)
		if err := handshakeWithParallelNatTraversal(resolved); err == nil {
			targetAddr = resolved
			break
		}
		lastErr = err
	}
	if targetAddr == nil {
		return fmt.Errorf("échec de connexion (toutes les adresses ont échoué): %v", lastErr)
	}
	k := addrKey(targetAddr)

	// 3) Root hash
	fmt.Println("Demande du Root Hash...")
	rootHash, err := requestData(targetAddr, 2, nil, false)
	if err != nil {
		return fmt.Errorf("échec RootRequest: %v", err)
	}
	if len(rootHash) != 32 {
		return fmt.Errorf("RootHash invalide reçu (taille=%d)", len(rootHash))
	}
	fmt.Printf("Root Hash reçu : %x\n", rootHash)

	// 4) Résolution du chemin optionnel
	targetHash := rootHash
	if remotePath != "" && remotePath != "." {
		targetHash, err = resolveRemoteHash(targetAddr, rootHash, remotePath)
		if err != nil {
			return err
		}
		fmt.Printf("Hash trouvé pour '%s' : %x\n", remotePath, targetHash)
	}

	// 5) keepalive UNIQUEMENT pendant le transfert
	ensurePeerKeepAlive(targetAddr)
	defer stopPeerKeepAliveByKey(k)

	// 6) Téléchargement
	if err := downloadNode(targetAddr, targetHash, destPath); err != nil {
		return err
	}
	return nil
}

// performHandshake effectue l'échange Hello/HelloReply avec un pair
// func performHandshake(addr *net.UDPAddr) error {
// 	if currentPrivateKey == nil || currentName == "" {
// 		return fmt.Errorf("vous devez d'abord vous enregistrer (commande 'register')")
// 	}

// 	fmt.Printf("Handshake avec %s...\n", addr)

// 	nameBytes := []byte(currentName)
// 	body := make([]byte, 4+len(nameBytes))
// 	binary.BigEndian.PutUint32(body[0:4], 0)
// 	copy(body[4:], nameBytes)

// 	// Hello/HelloReply peut prendre plusieurs secondes (récup clé serveur)
// 	_, err := requestDataWithTimeout(addr, 1, body, true, 15*time.Second)
// 	if err == nil {
// 		ensurePeerKeepAlive(addr)
// 	}
// 	return err
// }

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
				return nil, fmt.Errorf("Datum invalide: hash réponse != hash demandé")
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

// downloadNode télécharge un nœud (Datum), analyse son type et agit en conséquence
func downloadNode(addr *net.UDPAddr, hash []byte, path string) error {
	// Demander le Datum (Type 3)
	data, err := requestData(addr, 3, hash, false)
	if err != nil {
		return err
	}

	if len(data) == 0 {
		return fmt.Errorf("donnée vide reçue pour le hash %x", hash)
	}

	nodeType := data[0]
	content := data[1:]

	switch nodeType {
	case 0: // Chunk (Fichier)
		// Si c'est un fichier simple (pas un BigNode), on l'écrase pour éviter l'append infini
		// Note: Si ce Chunk fait partie d'un BigNode, c'est downloadBigNodeParallel qui gère l'écriture
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.Write(content)
		return err

	case 1: // Directory
		err := os.MkdirAll(path, 0755)
		if err != nil {
			return err
		}
		// Le contenu est une suite de (Nom 32o + Hash 32o)
		entrySize := 64
		if len(content)%entrySize != 0 {
			return fmt.Errorf("répertoire corrompu")
		}
		for i := 0; i < len(content); i += entrySize {
			nameBytes := content[i : i+32]
			childHash := content[i+32 : i+64]

			// Nettoyer le nom (enlever les bytes nuls)
			name := filepath.Base(string(bytes.TrimRight(nameBytes, "\x00"))) // Sécurité: filepath.Base
			childPath := filepath.Join(path, name)

			// Récursion
			if err := downloadNode(addr, childHash, childPath); err != nil {
				fmt.Printf("Erreur téléchargement %s: %v\n", name, err)
			}
		}

	case 2: // Big (Fichier fragmenté)
		// Contient une liste de hashs (enfants Chunk ou Big)
		// On doit s'assurer que le fichier est vide/créé avant de commencer
		// (Dans une implémentation robuste, on gérerait mieux l'ouverture)
		if len(content)%32 != 0 {
			return fmt.Errorf("nœud Big corrompu")
		}
		// Pour un BigNode racine, on doit s'assurer que le fichier est vide au départ
		// On le tronque ici avant de lancer le téléchargement parallèle qui fera des Append
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		if err == nil {
			f.Close()
		}
		return downloadBigNodeParallel(addr, content, path)

	case 3: // BigDirectory
		// Contient une liste de hashs (enfants Directory ou BigDirectory)
		if len(content)%32 != 0 {
			return fmt.Errorf("nœud BigDirectory corrompu")
		}
		for i := 0; i < len(content); i += 32 {
			childHash := content[i : i+32]
			if err := downloadNode(addr, childHash, path); err != nil {
				return err
			}
		}
	}
	return nil
}

// resolveRemoteHash parcourt l'arbre distant pour trouver le hash d'un fichier/dossier
func resolveRemoteHash(addr *net.UDPAddr, rootHash []byte, path string) ([]byte, error) {
	currentHash := rootHash
	// Nettoyer le chemin et le découper
	path = strings.Trim(path, "/")
	parts := strings.Split(path, "/")

	for _, part := range parts {
		if part == "" {
			continue
		}
		// Chercher 'part' dans le dossier courant
		nextHash, found, err := findEntryInDir(addr, currentHash, part)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("élément '%s' introuvable dans le chemin", part)
		}
		currentHash = nextHash
	}
	return currentHash, nil
}

// getCC récupère ou crée le contrôleur de congestion pour une adresse donnée
func getCC(addrStr string) *CongestionControl {
	ccMutex.Lock()
	defer ccMutex.Unlock()

	// On utilise l'IP comme clé (simplification)
	host, _, _ := net.SplitHostPort(addrStr)
	if cc, ok := ccMap[host]; ok {
		return cc
	}

	cc := &CongestionControl{
		cwnd:     1.0,  // Départ prudent (Slow Start)
		ssthresh: 64.0, // Seuil initial arbitraire
	}
	ccMap[host] = cc
	return cc
}

// findEntryInDir cherche un nom dans un nœud Directory ou BigDirectory
func findEntryInDir(addr *net.UDPAddr, hash []byte, name string) ([]byte, bool, error) {
	data, err := requestData(addr, 3, hash, false)
	if err != nil {
		return nil, false, err
	}
	if len(data) == 0 {
		return nil, false, nil
	}

	nodeType := data[0]
	content := data[1:]

	switch nodeType {
	case 1: // Directory
		entrySize := 64
		for i := 0; i < len(content); i += entrySize {
			if i+entrySize > len(content) {
				break
			}
			nameBytes := content[i : i+32]
			childHash := content[i+32 : i+64]
			entryName := string(bytes.TrimRight(nameBytes, "\x00"))
			if entryName == name {
				return childHash, true, nil
			}
		}
	case 3: // BigDirectory
		for i := 0; i < len(content); i += 32 {
			if i+32 > len(content) {
				break
			}
			childHash := content[i : i+32]
			// Récursion pour chercher dans les sous-blocs du répertoire
			foundHash, found, err := findEntryInDir(addr, childHash, name)
			if err != nil {
				return nil, false, err
			}
			if found {
				return foundHash, true, nil
			}
		}
	}
	return nil, false, nil
}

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

	fmt.Printf("Handshake avec %s...\n", addr)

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

		keyBytes, err := getPeerKey(senderName)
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
		rememberPeerNameForAddr(resp.from, senderName)
		return nil

	case 131: // RootReply (signé)
		if !resp.signed || len(resp.signature) != 64 {
			return fmt.Errorf("RootReply non signé (invalide)")
		}
		peerName, ok := peerNameForAddr(resp.from)
		if !ok {
			return fmt.Errorf("RootReply: peer inconnu pour %s (pas d'association)", resp.from.String())
		}
		keyBytes, err := getPeerKey(peerName)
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
		keyBytes, err := getPeerKey(peerName)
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

// parseCommandLine découpe la ligne de commande en respectant les guillemets
func parseCommandLine(input string) []string {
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
