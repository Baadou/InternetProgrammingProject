package client

import (
	"crypto/ecdsa"
	"fmt"
	"log"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"projet_protocole/src/main/crypto"
	"projet_protocole/src/main/merkle"
	"projet_protocole/src/main/protocol"
	"projet_protocole/src/main/transport"
	"sync"
	"time"
)

const (
	ServerURL            = "https://jch.irif.fr:8443"
	ServerUDPAddress     = "jch.irif.fr:8443"
	RegistrationInterval = 25 * time.Minute
)

// PeerInfo stocke les informations sur un pair connu.
type PeerInfo struct {
	PublicKey *ecdsa.PublicKey
	LastSeen  time.Time
}

// Peer représente un client dans le système P2P.
type Peer struct {
	Name       string
	privateKey *ecdsa.PrivateKey
	publicKey  []byte
	restClient *RestClient
	udp        *transport.UDPTransport

	rootHash   [32]byte
	datastore  map[[32]byte][]byte
	knownPeers map[string]*PeerInfo // name -> info
	peerLock   sync.RWMutex
}

// NewPeer crée et initialise un nouveau pair.
func NewPeer(name string, udpPort int, sharedDir string) (*Peer, error) {
	privKey, err := crypto.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("impossible de générer la clé privée: %w", err)
	}

	pubKeyBytes, err := crypto.PublicKeyToBytes(&privKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("impossible de formater la clé publique: %w", err)
	}

	udpTransport, err := transport.NewUDPTransport(udpPort)
	if err != nil {
		return nil, fmt.Errorf("impossible de démarrer le transport UDP: %w", err)
	}

	p := &Peer{
		Name:       name,
		privateKey: privKey,
		publicKey:  pubKeyBytes,
		restClient: NewRestClient(ServerURL),
		udp:        udpTransport,
		datastore:  make(map[[32]byte][]byte),
		knownPeers: make(map[string]*PeerInfo),
	}

	if sharedDir != "" {
		log.Printf("Indexation du dossier %s...", sharedDir)
		err := p.IndexDirectory(sharedDir)
		if err != nil {
			return nil, fmt.Errorf("échec de l'indexation du dossier: %w", err)
		}
		log.Printf("Indexation terminée. Hash racine: %x", p.rootHash)
	}

	log.Printf("Pair '%s' initialisé sur le port UDP %d\n", name, udpPort)
	return p, nil
}

// Start lance les routines principales du pair.
func (p *Peer) Start() {
	go p.periodicRegistration()
	p.listenUDP()
}

// periodicRegistration s'enregistre auprès du serveur et renouvelle l'enregistrement.
func (p *Peer) periodicRegistration() {
	serverAddr, err := net.ResolveUDPAddr("udp", ServerUDPAddress)
	if err != nil {
		log.Fatalf("Impossible de résoudre l'adresse UDP du serveur: %v", err)
	}

	registerAndAnnounce := func() {
		log.Println("Tentative d'enregistrement auprès du serveur REST...")
		if err := p.restClient.RegisterPeer(p.Name, p.publicKey); err != nil {
			log.Printf("Erreur lors de l'enregistrement: %v", err)
			return
		}
		log.Println("Enregistrement REST réussi.")

		log.Println("Envoi du Hello UDP au serveur pour l'enregistrement de l'adresse...")
		helloMsg, err := protocol.NewHello(rand.Uint32(), p.Name, p.privateKey)
		if err != nil {
			log.Printf("Erreur lors de la création du message Hello: %v", err)
			return
		}
		if err := p.udp.Send(serverAddr, helloMsg); err != nil {
			log.Printf("Erreur lors de l'envoi du Hello UDP: %v", err)
		}
	}

	registerAndAnnounce()
	ticker := time.NewTicker(RegistrationInterval)
	defer ticker.Stop()
	for range ticker.C {
		registerAndAnnounce()
	}
}

// listenUDP est la boucle principale qui attend et traite les messages UDP.
func (p *Peer) listenUDP() {
	log.Println("Écoute des messages UDP...")
	for {
		msg, addr, err := p.udp.Receive()
		if err != nil {
			log.Printf("Erreur de réception UDP: %v", err)
			continue
		}
		log.Printf("Message reçu de %s: Type=%d, ID=%d", addr.String(), msg.Type, msg.ID)
		go p.handleMessage(msg, addr)
	}
}

// handleMessage traite un message UDP entrant.
func (p *Peer) handleMessage(msg protocol.Message, addr *net.UDPAddr) {
	switch msg.Type {
	case protocol.Ping:
		p.udp.Send(addr, protocol.Message{ID: msg.ID, Type: protocol.Ok})

	case protocol.Hello:
		p.handleHello(msg, addr)

	case protocol.RootRequest:
		p.handleRootRequest(msg, addr)

	case protocol.DatumRequest:
		p.handleDatumRequest(msg, addr)
	}
}

func (p *Peer) handleHello(msg protocol.Message, addr *net.UDPAddr) {
	if len(msg.Body) <= 4 {
		log.Printf("Hello reçu invalide de %s: corps trop court", addr)
		return
	}
	peerName := string(msg.Body[4:])

	keyBytes, err := p.restClient.GetPeerKey(peerName)
	if err != nil {
		log.Printf("Impossible de récupérer la clé pour %s: %v", peerName, err)
		return
	}
	pubKey, err := crypto.BytesToPublicKey(keyBytes)
	if err != nil {
		log.Printf("Clé publique invalide pour %s: %v", peerName, err)
		return
	}

	dataToVerify, _ := protocol.GetSignableData(msg)
	if !crypto.Verify(pubKey, dataToVerify, msg.Signature) {
		log.Printf("Signature du Hello de %s invalide", peerName)
		return
	}

	log.Printf("Handshake réussi avec %s", peerName)
	p.peerLock.Lock()
	p.knownPeers[peerName] = &PeerInfo{PublicKey: pubKey, LastSeen: time.Now()}
	p.peerLock.Unlock()

	// Répondre avec un HelloReply
	reply, err := protocol.NewHelloReply(msg.ID, p.Name, p.privateKey)
	if err != nil {
		log.Printf("Erreur création HelloReply pour %s: %v", peerName, err)
		return
	}
	p.udp.Send(addr, reply)
}

func (p *Peer) handleRootRequest(msg protocol.Message, addr *net.UDPAddr) {
	reply, err := protocol.NewRootReply(msg.ID, p.rootHash, p.privateKey)
	if err != nil {
		log.Printf("Erreur création RootReply: %v", err)
		return
	}
	log.Printf("Envoi du hash racine %x à %s", p.rootHash, addr)
	p.udp.Send(addr, reply)
}

func (p *Peer) handleDatumRequest(msg protocol.Message, addr *net.UDPAddr) {
	if len(msg.Body) != 32 {
		log.Printf("DatumRequest invalide de %s: corps de taille incorrecte", addr)
		return
	}
	var hash [32]byte
	copy(hash[:], msg.Body)

	p.peerLock.RLock()
	datum, found := p.datastore[hash]
	p.peerLock.RUnlock()

	if found {
		log.Printf("Envoi du datum %x à %s", hash, addr)
		reply := protocol.NewDatum(msg.ID, datum)
		p.udp.Send(addr, reply)
	} else {
		log.Printf("Datum %x non trouvé pour %s", hash, addr)
		reply, err := protocol.NewNoDatum(msg.ID, hash, p.privateKey)
		if err != nil {
			log.Printf("Erreur création NoDatum: %v", err)
			return
		}
		p.udp.Send(addr, reply)
	}
}

// --- Logique de l'arbre de Merkle ---

func (p *Peer) storeDatum(datum []byte) [32]byte {
	hash := merkle.HashDatum(datum)
	p.peerLock.Lock()
	p.datastore[hash] = datum
	p.peerLock.Unlock()
	return hash
}

func (p *Peer) IndexDirectory(dirPath string) error {
	files, err := os.ReadDir(dirPath)
	if err != nil {
		return fmt.Errorf("lecture du dossier %s impossible: %w", dirPath, err)
	}

	dirEntries := make(map[string][32]byte)
	fileCount := 0
	for _, file := range files {
		if !file.IsDir() {
			fileCount++
		}
	}

	if fileCount > merkle.DirMaxEntries {
		return fmt.Errorf("le dossier %s contient %d fichiers, max supporté: %d", dirPath, fileCount, merkle.DirMaxEntries)
	}

	for _, file := range files {
		if file.IsDir() {
			continue
		}
		filePath := filepath.Join(dirPath, file.Name())
		content, err := os.ReadFile(filePath)
		if err != nil {
			log.Printf("AVERTISSEMENT: lecture du fichier %s impossible: %v", filePath, err)
			continue
		}

		fileRootHash, err := p.buildFileTree(content)
		if err != nil {
			log.Printf("AVERTISSEMENT: construction de l'arbre pour %s impossible: %v", filePath, err)
			continue
		}
		dirEntries[file.Name()] = fileRootHash
	}

	// Pour une map déterministe, il faudrait trier les clés avant de construire le datum.
	// Pour la simplicité, nous ignorons cela ici.
	rootDatum, err := merkle.BuildDirectoryDatum(dirEntries)
	if err != nil {
		return fmt.Errorf("construction du datum du dossier racine impossible: %w", err)
	}

	p.rootHash = p.storeDatum(rootDatum)
	return nil
}

func (p *Peer) buildFileTree(content []byte) ([32]byte, error) {
	if len(content) == 0 {
		datum := merkle.BuildChunkDatum([]byte{})
		return p.storeDatum(datum), nil
	}

	var chunkHashes [][32]byte
	for i := 0; i < len(content); i += merkle.ChunkSize {
		end := i + merkle.ChunkSize
		if end > len(content) {
			end = len(content)
		}
		chunkData := content[i:end]
		datum := merkle.BuildChunkDatum(chunkData)
		h := p.storeDatum(datum)
		chunkHashes = append(chunkHashes, h)
	}

	if len(chunkHashes) == 1 {
		return chunkHashes[0], nil
	}

	currentLevelHashes := chunkHashes
	for len(currentLevelHashes) > 1 {
		var nextLevelHashes [][32]byte
		for i := 0; i < len(currentLevelHashes); {
			end := i + merkle.BigNodeMaxChildren
			if end > len(currentLevelHashes) {
				end = len(currentLevelHashes)
			}
			if len(currentLevelHashes)-end == 1 {
				end--
			}

			group := currentLevelHashes[i:end]
			datum, err := merkle.BuildBigDatum(group)
			if err != nil {
				return [32]byte{}, err
			}
			h := p.storeDatum(datum)
			nextLevelHashes = append(nextLevelHashes, h)
			i = end
		}
		currentLevelHashes = nextLevelHashes
	}
	return currentLevelHashes[0], nil
}
