package src

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
)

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
func IndexDirectory(path string) ([]byte, error) {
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

	// Si le dossier est vide, on crée un nœud Directory vide (Type 1) et on retourne son hash
	if len(dirEntries) == 0 {
		return storeNode([]byte{1}), nil
	}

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
	if len(hashes) == 0 {
		return nil, fmt.Errorf("buildMerkleTree appelé avec une liste vide")
	}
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

// printMerkleTree affiche récursivement la structure du dossier partagé
func PrintMerkleTree(hash []byte, indent string) {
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
				PrintMerkleTree(childHash, indent+"  ")
			} else {
				fmt.Println("")
			}
		}
	case 3: // BigDirectory
		for i := 0; i < len(content); i += 32 {
			page := 1 // Compteur pour voir les pages
			if i+32 > len(content) {
				break
			}
			fmt.Printf("cut\n", indent, page)
			page++
			PrintMerkleTree(content[i:i+32], indent)
		}
	}
}
