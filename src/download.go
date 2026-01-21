package src

import (
	"bytes"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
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
	// 1. Vérification stricte de la connexion existante
	targetAddr := GetActivePeerAddr(peerName)
	if targetAddr == nil {
		return fmt.Errorf("vous n'êtes pas connecté à '%s'. Tapez 'connect %s' d'abord", peerName, peerName)
	}

	fmt.Printf("📂  Listing sur connexion existante vers %s (%s)...\n", peerName, targetAddr.String())

	// 2. Root Hash (Directement via le tunnel existant)
	rootHash, err := requestData(targetAddr, 2, nil, false)
	if err != nil {
		return fmt.Errorf("pas de réponse (le tunnel est-il mort ?) : %v", err)
	}

	fmt.Printf("Root Hash: %x\n", rootHash)
	return fetchAndPrintMerkleTree(targetAddr, rootHash, "")
}

// fetchAndPrintMerkleTree télécharge un nœud et l'affiche avec une structure arborescente (Tree-like)
func fetchAndPrintMerkleTree(addr *net.UDPAddr, hash []byte, prefix string) error {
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
	case 1: // Directory (Dossier logique)
		// 1. D'abord, on récupère TOUTES les entrées pour savoir qui est la dernière
		type NodeEntry struct {
			name string
			hash []byte
		}
		var entries []NodeEntry

		entrySize := 64 // 32 bytes Name + 32 bytes Hash
		for i := 0; i < len(content); i += entrySize {
			if i+entrySize > len(content) {
				break
			}
			nameBytes := content[i : i+32]
			childHash := content[i+32 : i+64]
			name := string(bytes.TrimRight(nameBytes, "\x00"))
			entries = append(entries, NodeEntry{name: name, hash: childHash})
		}

		// 2. On itère sur les entrées en dessinant l'arbre
		for i, entry := range entries {
			isLast := (i == len(entries)-1) // Est-ce le dernier élément de la liste ?

			// Déterminer les traits graphiques
			connector := "├── "
			childPrefix := "│   "
			if isLast {
				connector = "└── "
				childPrefix = "    "
			}

			// Analyse de l'enfant (Type, Icone)
			// Pour cela, on doit faire une petite requête réseau pour avoir le header du fils
			childData, err := requestData(addr, 3, entry.hash, false)

			typeLabel := ""
			sizeLabel := ""
			icon := "❓"
			isDir := false

			if err == nil && len(childData) > 0 {
				childType := childData[0]
				switch childType {
				case 0: // Chunk (Fichier simple)
					icon = getIconForName(entry.name, false)
					sz := int64(len(childData) - 1)
					// On utilise formatBytes s'il est accessible dans le package src, sinon on formate manuellement
					sizeLabel = fmt.Sprintf("\033[90m(%s)\033[0m", formatBytes(sz))
				case 2: // BigFile
					typeLabel = "\033[36m[BIG]\033[0m"
					icon = getIconForName(entry.name, false)
					// Note: On ne calcule pas la taille récursivement ici pour ne pas tuer le réseau
					sizeLabel = "\033[90m(inconnu)\033[0m"
				case 1: // Directory
					icon = getIconForName(entry.name, true)
					isDir = true
				case 3: // BigDirectory
					typeLabel = "\033[35m[BIG-DIR]\033[0m"
					icon = "🗃️ "
					isDir = true
				}
			}

			// Affichage de la ligne courante
			// prefix : indentation héritée des parents (ex: "│   │   ")
			// connector : la branche actuelle (ex: "├── ")
			fmt.Printf("%s%s%s %s %s %s\n", prefix, connector, icon, entry.name, typeLabel, sizeLabel)

			// Récursion
			if isDir {
				// On passe le nouveau préfixe aux enfants
				if err := fetchAndPrintMerkleTree(addr, entry.hash, prefix+childPrefix); err != nil {
					fmt.Printf("%s  ⚠️ [Erreur lecture sous-dossier]\n", prefix+childPrefix)
				}
			}
		}

	case 3: // BigDirectory (Découpage technique)
		// Pour un BigDirectory, c'est transparent : on continue avec le même préfixe
		// car visuellement on veut que ça ressemble à une seule longue liste.
		for i := 0; i < len(content); i += 32 {
			if i+32 > len(content) {
				break
			}
			if err := fetchAndPrintMerkleTree(addr, content[i:i+32], prefix); err != nil {
				fmt.Printf("%s❌ [Erreur partie dossier]\n", prefix)
			}
		}
	}
	return nil
}

// --- TÉLÉCHARGEMENT (CLIENT) ---

// StartDownload orchestre le téléchargement depuis un pair
// StartDownload orchestre le téléchargement depuis un pair
func StartDownload(peerName, remotePath, destPath string) error {
	// 1. Vérification stricte
	targetAddr := GetActivePeerAddr(peerName)
	if targetAddr == nil {
		return fmt.Errorf("non connecté à '%s'. Utilisez 'connect %s'", peerName, peerName)
	}

	fmt.Printf("⬇️   Téléchargement via tunnel actif vers %s...\n", targetAddr.String())

	// 2. On attaque direct (Plus de ConnectToAny ici !)
	fmt.Println("Demande du Root Hash...")
	rootHash, err := requestData(targetAddr, 2, nil, false)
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
	fmt.Println("🚀  Démarrage du transfert de données...")
	start := time.Now()

	if err := downloadNode(targetAddr, targetHash, destPath); err != nil {
		return err
	}

	duration := time.Since(start)
	fmt.Printf("\n🎉  Téléchargement terminé en %s !\n", duration.Round(time.Millisecond))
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
		fmt.Printf("📂  Création dossier : %s\n", path)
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
		nbBlocks := len(content) / 32
		fmt.Printf("📦  Téléchargement gros fichier : %s (%d blocs)...\n", filepath.Base(path), nbBlocks)

		// ON OUVRE LE FICHIER UNE SEULE FOIS ICI
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		if err != nil {
			return err
		}
		// On s'assure qu'il sera fermé à la fin du téléchargement complet
		defer f.Close()

		// On lance le téléchargement parallèle en lui passant le fichier ouvert
		if err := downloadBigNodeParallel(addr, content, f); err != nil {
			return err
		}
		fmt.Printf("✅  %s terminé.\n", filepath.Base(path))
		return nil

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
