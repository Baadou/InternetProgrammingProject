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

//ls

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
	fetch := func(h []byte) ([]byte, error) {
		return requestData(addr, 3, h, false)
	}
	return renderMerkleTree(hash, prefix, fetch, false)
}

// doawnload

// StartDownload commence le téléchargement depuis un pair
func StartDownload(peerName, remotePath, destPath string) error {
	targetAddr := GetActivePeerAddr(peerName)
	if targetAddr == nil {
		return fmt.Errorf("non connecté à '%s'. Utilisez 'connect %s'", peerName, peerName)
	}
	fmt.Printf("⬇️   Téléchargement via tunnel actif vers %s...\n", targetAddr.String())
	fmt.Println("Demande du Root Hash...")
	rootHash, err := requestData(targetAddr, 2, nil, false)
	fmt.Printf("Root Hash reçu : %x\n", rootHash)
	// navigation vers le hash cible si un chemin distant est spécifié
	targetHash := rootHash
	if remotePath != "" && remotePath != "." {
		targetHash, err = navigateToRemoteHash(targetAddr, rootHash, remotePath)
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

// navigateToRemoteHash parcourt l'arbre distant pour trouver le hash d'un fichier/dossier
func navigateToRemoteHash(addr *net.UDPAddr, rootHash []byte, path string) ([]byte, error) {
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

// downloadNode télécharge un nœud (Datum), agit en fonction de son type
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
	case 0:
		return downloadChunk(content, path)
	case 1:
		return downloadDirectory(addr, content, path)
	case 2:
		return downloadBigFile(addr, content, path)
	case 3:
		return downloadBigDirectory(addr, content, path)
	}
	return nil
}

// downloadChunk sauvegarde un petit fichier (Type 0) directement
func downloadChunk(content []byte, path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(content)
	return err
}

// downloadDirectory crée un dossier et télécharge récursivement ses enfants (Type 1)
func downloadDirectory(addr *net.UDPAddr, content []byte, path string) error {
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

		name := string(bytes.TrimRight(nameBytes, "\x00"))
		name = filepath.Base(name) // Sécurité basique

		if name == "" || name == "." {
			continue
		}

		childPath := filepath.Join(path, name)
		if err := downloadNode(addr, childHash, childPath); err != nil {
			fmt.Printf("Erreur téléchargement %s: %v\n", name, err)
		}
	}
	return nil
}

// downloadBigFile télécharge un gros fichier en parallèle (Type 2)
func downloadBigFile(addr *net.UDPAddr, content []byte, path string) error {
	if len(content)%32 != 0 {
		return fmt.Errorf("nœud Big corrompu")
	}
	fmt.Printf("taille %d", len(content))
	fmt.Printf("📦  Téléchargement gros fichier : %s ...\n", filepath.Base(path))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := downloadBigNodeParallel(addr, content, f); err != nil {
		return err
	}
	fmt.Printf("✅  %s terminé.\n", filepath.Base(path))
	return nil
}

// downloadBigDirectory télécharge un gros dossier (Type 3), récursion
func downloadBigDirectory(addr *net.UDPAddr, content []byte, path string) error {
	if len(content)%32 != 0 {
		return fmt.Errorf("nœud BigDirectory corrompu")
	}

	// Créer le dossier une seule fois
	fmt.Printf("📂  Création dossier : %s\n", path)
	err := os.MkdirAll(path, 0755)
	if err != nil {
		return err
	}

	// Un BigDirectory contient des références vers des blocs Directory (Type 1)
	// Chaque bloc contient des entrées (name + hash) du même répertoire
	for i := 0; i < len(content); i += 32 {
		childHash := content[i : i+32]
		// Récupérer le bloc Directory
		data, err := requestData(addr, 3, childHash, false)
		if err != nil {
			return err
		}
		if len(data) == 0 {
			continue
		}

		nodeType := data[0]
		blockContent := data[1:]

		// Ce doit être un Directory (Type 1)
		if nodeType != 1 {
			return fmt.Errorf("BigDirectory contient un nœud de type %d (attendu: 1)", nodeType)
		}

		// Traiter les entrées du bloc Directory
		entrySize := 64
		for j := 0; j < len(blockContent); j += entrySize {
			if j+entrySize > len(blockContent) {
				break
			}
			nameBytes := blockContent[j : j+32]
			entryHash := blockContent[j+32 : j+64]

			name := string(bytes.TrimRight(nameBytes, "\x00"))
			name = filepath.Base(name)

			if name == "" || name == "." {
				continue
			}

			childPath := filepath.Join(path, name)
			if err := downloadNode(addr, entryHash, childPath); err != nil {
				fmt.Printf("Erreur téléchargement %s: %v\n", name, err)
			}
		}
	}
	return nil
}

// downloadBigNodeParallel télécharge les enfants d'un nœud Big en parallèle (Sliding Window + Congestion Control)
func downloadBigNodeParallel(addr *net.UDPAddr, content []byte, f *os.File) error {
	cc := getCC(addr.String())
	// Découpage des hashs enfants
	var childHashes [][]byte
	for i := 0; i < len(content); i += 32 {
		childHashes = append(childHashes, content[i:i+32])
	}
	total := len(childHashes)
	// Canal pour recevoir les résultats
	resCh := make(chan result, total)
	// Gestion de la fenêtre glissante
	inflight := 0
	nextToSend := 0
	cond := sync.NewCond(&sync.Mutex{})
	// Goroutine "Sender" : envoie les requêtes avec contrôle de congestion
	go func() {
		for nextToSend < total { // Tant qu'il reste des chunks à demander
			cond.L.Lock()
			cc.mu.Lock()
			winSize := int(cc.cwnd) // Récupérer la taille de la fenêtre (cwnd)
			cc.mu.Unlock()
			if winSize < 1 {
				winSize = 1
			}
			for inflight >= winSize { // Attendre si la fenêtre est pleine
				cond.Wait() // bloque jusqu'à ce qu'une requête se termine
				cc.mu.Lock()
				winSize = int(cc.cwnd)
				cc.mu.Unlock()
				if winSize < 1 {
					winSize = 1
				}
			}
			inflight++ // envoyer la prochaine requête
			idx := nextToSend
			hash := childHashes[idx]
			nextToSend++
			cond.L.Unlock()
			// Lancer la requête dans une goroutine séparée
			go requestAndUpdateCongestion(addr, hash, idx, cc, cond, &inflight, resCh)
		}
	}()
	// Boucle "Receiver" : traiter les résultats au fur et à mesure
	return processDownloadResults(resCh, total, addr, f)
}

// result est utilisé pour transmettre les résultats de téléchargement de chunks
type result struct {
	idx  int
	data []byte
	err  error
}

// requestAndUpdateCongestion envoie une requête et ajuste la fenêtre de congestion selon le résultat
func requestAndUpdateCongestion(addr *net.UDPAddr, hash []byte, idx int, cc *CongestionControl, cond *sync.Cond, inflight *int, resCh chan result) {
	data, err := requestData(addr, 3, hash, false)
	// Mise à jour congestion control (AIMD)
	cc.mu.Lock()
	if err == nil {
		if cc.cwnd < cc.ssthresh {
			cc.cwnd += 1.0 // Slow Start
		} else {
			cc.cwnd += 1.0 / cc.cwnd // eviter la congestion
		}
	} else {
		cc.ssthresh = math.Max(cc.cwnd/2.0, 1.0) // réduire le seuil
		cc.cwnd = 1.0                            // reset à Slow Start
	}
	cc.mu.Unlock()
	cond.L.Lock()
	*inflight--
	cond.Signal() // notifier le sender qu'une place est libre
	cond.L.Unlock()
	resCh <- result{idx: idx, data: data, err: err}
}

// processDownloadResults reçoit les chunks dans le désordre, les réordonne et écrit séquentiellement
func processDownloadResults(resCh chan result, total int, addr *net.UDPAddr, f *os.File) error {
	buffer := make(map[int][]byte)
	nextToProcess := 0
	for nextToProcess < total {
		res := <-resCh
		if res.err != nil {
			return res.err
		}
		buffer[res.idx] = res.data
		// Traiter tout ce qui est consécutif
		for {
			data, ok := buffer[nextToProcess]
			if !ok { // il manque encore des chunks
				break
			}
			delete(buffer, nextToProcess)
			if len(data) > 0 {
				if err := writeChunkToFile(data, addr, f); err != nil {
					return err
				}
			}
			nextToProcess++
		}
	}
	return nil
}

// writeChunkToFile écrit un chunk (Type 0) ou récurse sur un Big (Type 2)
func writeChunkToFile(data []byte, addr *net.UDPAddr, f *os.File) error {
	nodeType := data[0]
	switch nodeType {
	case 0: // Chunk : écriture directe
		if _, err := f.Write(data[1:]); err != nil {
			return fmt.Errorf("erreur écriture fichier: %v", err)
		}
	case 2: // Big : récursion avec le même descripteur de fichier
		if err := downloadBigNodeParallel(addr, data[1:], f); err != nil {
			return err
		}
	}
	return nil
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
