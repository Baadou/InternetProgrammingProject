package src

import (
	"bytes"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// downloadBigNodeParallel télécharge les enfants d'un nœud Big en parallèle (Sliding Window + Congestion Control)
func downloadBigNodeParallel(addr *net.UDPAddr, content []byte, f *os.File) error {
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
				data, err := requestData(addr, 3, h, false)

				cc.mu.Lock()
				if err == nil {
					if cc.cwnd < cc.ssthresh {
						cc.cwnd += 1.0
					} else {
						cc.cwnd += 1.0 / cc.cwnd
					}
				} else {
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

	// Boucle "Receiver" : Réordonnancement et écriture SÉQUENTIELLE
	buffer := make(map[int][]byte)
	nextToProcess := 0

	for nextToProcess < total {
		res := <-resCh
		if res.err != nil {
			return res.err
		}
		buffer[res.idx] = res.data

		// Traiter tout ce qui est consécutif et prêt
		for {
			data, ok := buffer[nextToProcess]
			if !ok {
				break
			}
			delete(buffer, nextToProcess)

			if len(data) > 0 {
				nodeType := data[0]
				switch nodeType {
				case 0: // Chunk
					// Écriture directe dans le fichier déjà ouvert
					// Pas besoin de Seek car on écrit séquentiellement (0, 1, 2...)
					if _, err := f.Write(data[1:]); err != nil {
						return fmt.Errorf("erreur écriture fichier: %v", err)
					}
				case 2: // Big (Récursif)
					// On passe le MÊME descripteur de fichier à la récursion
					if err := downloadBigNodeParallel(addr, data[1:], f); err != nil {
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

// ListRemoteFiles récupère le root hash et lance l'affichage distant
// ListRemoteFiles récupère le root hash et lance l'affichage distant
func ListRemoteFiles(peerName string) error {
	addrs, err := GetPeerAddresses(peerName)
	if err != nil || len(addrs) == 0 {
		return fmt.Errorf("impossible de trouver l'adresse de %s", peerName)
	}

	var targets []*net.UDPAddr
	for _, addrStr := range addrs {
		if resolved, err := net.ResolveUDPAddr("udp", addrStr); err == nil {
			targets = append(targets, resolved)
		}
	}
	sort.Slice(targets, func(i, j int) bool {
		return targets[i].IP.To4() != nil && targets[j].IP.To4() == nil
	})

	// 1. Connexion
	targetAddr, err := ConnectToAny(targets)
	if err != nil {
		return err
	}

	// --- STABILISATION ---
	// On active le keepalive même pour un ls, au cas où ça dure longtemps
	k := addrKey(targetAddr)
	EnsurePeerKeepAlive(targetAddr)
	defer stopPeerKeepAliveByKey(k)

	time.Sleep(500 * time.Millisecond) // Pause anti-race condition
	// ---------------------

	// 2. Root Hash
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

// --- TÉLÉCHARGEMENT (CLIENT) ---

// StartDownload orchestre le téléchargement depuis un pair
// StartDownload orchestre le téléchargement depuis un pair
func StartDownload(peerName, remotePath, destPath string) error {
	// 1) Récupérer les adresses
	addrs, err := GetPeerAddresses(peerName)
	if err != nil || len(addrs) == 0 {
		return fmt.Errorf("impossible de trouver l'adresse de %s", peerName)
	}

	// Préparation des cibles
	var targets []*net.UDPAddr
	for _, addrStr := range addrs {
		if resolved, err := net.ResolveUDPAddr("udp", addrStr); err == nil {
			targets = append(targets, resolved)
		}
	}
	sort.Slice(targets, func(i, j int) bool {
		return targets[i].IP.To4() != nil && targets[j].IP.To4() == nil
	})

	// --- ÉTAPE 1 : CONNEXION (La Course) ---
	fmt.Printf("Tentative de connexion à %s (sur %d adresses)...\n", peerName, len(targets))
	targetAddr, err := ConnectToAny(targets)
	if err != nil {
		return err
	}
	fmt.Printf("✅ Connexion établie avec %s sur %s\n", peerName, targetAddr.String())

	// --- CORRECTION "RACE CONDITION" ---
	// 1. On lance le KeepAlive tout de suite pour garder le NAT ouvert
	k := addrKey(targetAddr)
	EnsurePeerKeepAlive(targetAddr)
	defer stopPeerKeepAliveByKey(k)

	// 2. PAUSE DE STABILISATION (Le "Deux Temps")
	// On laisse 500ms au pair pour finir de traiter le Handshake avant de demander des données.
	fmt.Println("Stabilisation de la connexion...")
	time.Sleep(500 * time.Millisecond)
	// -----------------------------------

	// --- ÉTAPE 2 : TÉLÉCHARGEMENT ---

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

	// 5) Lancer le téléchargement récursif
	if err := downloadNode(targetAddr, targetHash, destPath); err != nil {
		return err
	}

	fmt.Println()
	return nil
}

// downloadNode télécharge un nœud (Datum), analyse son type et agit en conséquence
func downloadNode(addr *net.UDPAddr, hash []byte, path string) error {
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
	case 0: // Chunk (Petit Fichier)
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
		entrySize := 64
		if len(content)%entrySize != 0 {
			return fmt.Errorf("répertoire corrompu (taille %d non multiple de 64)", len(content))
		}
		for i := 0; i < len(content); i += entrySize {
			nameBytes := content[i : i+32]
			childHash := content[i+32 : i+64]

			// Nettoyage du nom
			name := string(bytes.TrimRight(nameBytes, "\x00"))
			// Sécurité basique
			name = filepath.Base(name)

			if name == "" || name == "." {
				continue
			}

			childPath := filepath.Join(path, name)
			if err := downloadNode(addr, childHash, childPath); err != nil {
				fmt.Printf("Erreur téléchargement %s: %v\n", name, err)
			}
		}

	case 2: // Big File (Gros Fichier)
		if len(content)%32 != 0 {
			return fmt.Errorf("nœud Big corrompu")
		}

		// ON OUVRE LE FICHIER UNE SEULE FOIS ICI
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		if err != nil {
			return err
		}
		// On s'assure qu'il sera fermé à la fin du téléchargement complet
		defer f.Close()

		// On lance le téléchargement parallèle en lui passant le fichier ouvert
		return downloadBigNodeParallel(addr, content, f)

	case 3: // BigDirectory (Gros Dossier)
		if len(content)%32 != 0 {
			return fmt.Errorf("nœud BigDirectory corrompu")
		}
		// Un BigDirectory est juste une suite de sous-arbres qui partagent le MÊME path
		for i := 0; i < len(content); i += 32 {
			childHash := content[i : i+32]
			// Récursion simple : on continue de remplir le même dossier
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
