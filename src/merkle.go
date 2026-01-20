package src

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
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

// IndexDirectory lance l'indexation récursive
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

// --- UTILITAIRES D'AFFICHAGE (Visualisation Arborescente) ---

// formatBytes convertit une taille en octets en string lisible (KB, MB)
func formatBytes(size int64) string {
	const unit = 1024
	if size < unit {
		return fmt.Sprintf("%d B", size)
	}
	div, exp := int64(unit), 0
	for n := size / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(size)/float64(div), "KMGTPE"[exp])
}

// calculateSize parcourt l'arbre pour calculer la taille totale
func calculateSize(hash []byte) int64 {
	dbMutex.RLock()
	data, exists := database[string(hash)]
	dbMutex.RUnlock()

	if !exists || len(data) == 0 {
		return 0
	}
	nodeType := data[0]
	content := data[1:]

	switch nodeType {
	case 0: // Chunk
		return int64(len(content))
	case 2: // BigFile
		var totalSize int64
		for i := 0; i < len(content); i += 32 {
			if i+32 > len(content) {
				break
			}
			totalSize += calculateSize(content[i : i+32])
		}
		return totalSize
	default:
		return 0
	}
}

// getIconForName choisit une icône selon l'extension
func getIconForName(name string, isDir bool) string {
	if isDir {
		return "📂"
	}
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp":
		return "🖼️ "
	case ".mp4", ".mkv", ".webm", ".avi", ".mov":
		return "🎬"
	case ".mp3", ".wav", ".flac", ".ogg":
		return "🎵"
	case ".txt", ".md", ".go", ".c", ".py", ".js", ".html":
		return "📄"
	case ".zip", ".rar", ".tar", ".gz", ".7z":
		return "📦"
	case ".pdf", ".doc", ".docx":
		return "📑"
	default:
		return "📃"
	}
}

// PrintMerkleTree affiche l'arbre avec des traits de liaison (Style "tree")
func PrintMerkleTree(hash []byte, prefix string) {
	dbMutex.RLock()
	data, exists := database[string(hash)]
	dbMutex.RUnlock()

	if !exists || len(data) == 0 {
		fmt.Printf("%s[!] Hash introuvable: %x\n", prefix, hash)
		return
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

			// Analyse de l'enfant (Type, Taille, Icone)
			dbMutex.RLock()
			childData, childExists := database[string(entry.hash)]
			dbMutex.RUnlock()

			typeLabel := ""
			sizeLabel := ""
			icon := "❓"
			isDir := false

			if childExists && len(childData) > 0 {
				switch childData[0] {
				case 0: // Chunk (Fichier simple)
					// typeLabel = "\033[32m[F]\033[0m" // Optionnel: Trop chargé avec les traits ?
					icon = getIconForName(entry.name, false)
					sz := int64(len(childData) - 1)
					sizeLabel = fmt.Sprintf("\033[90m(%s)\033[0m", formatBytes(sz)) // Gris
				case 2: // BigFile
					typeLabel = "\033[36m[BIG]\033[0m"
					icon = getIconForName(entry.name, false)
					sz := calculateSize(entry.hash)
					sizeLabel = fmt.Sprintf("\033[90m(%s)\033[0m", formatBytes(sz))
				case 1: // Directory
					// typeLabel = "\033[34m[DIR]\033[0m"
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
				PrintMerkleTree(entry.hash, prefix+childPrefix)
			}
		}

	case 3: // BigDirectory (Découpage technique)
		// Pour un BigDirectory, c'est transparent : on continue avec le même préfixe
		// car visuellement on veut que ça ressemble à une seule longue liste.
		for i := 0; i < len(content); i += 32 {
			if i+32 > len(content) {
				break
			}
			PrintMerkleTree(content[i:i+32], prefix)
		}
	}
}
