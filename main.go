package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// URL du serveur central (à adapter selon votre configuration)
const ServerURL = "https://jch.irif.fr:8443"
const ServerUDPAddr = "jch.irif.fr:8443"

// Variables globales pour gérer l'état et la connexion UDP
var udpConn *net.UDPConn
var currentPrivateKey *ecdsa.PrivateKey
var currentName string

func main() {
	reader := bufio.NewReader(os.Stdin)

	fmt.Println("Client P2P démarré.")
	fmt.Println("Commandes disponibles :")
	fmt.Println("  peers           : Lister les pairs connus du serveur")
	fmt.Println("  register <nom>  : S'enregistrer (envoie la clé publique)")
	fmt.Println("  exit            : Quitter")

	// Démarrer l'écoute UDP sur un port aléatoire
	var err error
	udpConn, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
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
		parts := strings.Fields(input)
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
			name := parts[1]

			// 1. Générer la paire de clés ECDSA
			privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				fmt.Printf("Erreur de génération de clé : %v\n", err)
				continue
			}

			// 2. Extraire et formater la clé publique en 64 octets
			publicKey := privateKey.Public().(*ecdsa.PublicKey)
			formattedKey := make([]byte, 64)
			publicKey.X.FillBytes(formattedKey[:32])
			publicKey.Y.FillBytes(formattedKey[32:])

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
			}
		case "exit", "quit":
			return
		default:
			fmt.Println("Commande inconnue.")
		}
	}
}

// --- FONCTIONS AUXILIAIRES ---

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
	serverAddr, err := net.ResolveUDPAddr("udp", ServerUDPAddr)
	if err != nil {
		fmt.Printf("Erreur résolution adresse serveur UDP: %v\n", err)
		return
	}

	packet := makeHelloPacket(1, name, key) // Type 1 = Hello
	_, err = udpConn.WriteToUDP(packet, serverAddr)
	if err != nil {
		fmt.Printf("Erreur envoi Hello UDP: %v\n", err)
	} else {
		fmt.Println("Message Hello UDP envoyé au serveur.")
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
		fmt.Printf("[DEBUG] Reçu %d octets de %s\n", n, addr)

		// Analyse minimale du header (6 octets)
		// Id (4) | Type (1) | Length (1)
		if n < 6 {
			fmt.Println("[DEBUG] Paquet ignoré (trop court)")
			continue
		}
		msgType := buf[4]
		// msgLen := buf[5]
		id := binary.BigEndian.Uint32(buf[0:4])
		fmt.Printf("[DEBUG] Header analysé : ID=%d, Type=%d\n", id, msgType)

		// Si on reçoit un Hello (Type 1), on doit répondre HelloReply (Type 130)
		// C'est l'étape de vérification du serveur
		if msgType == 1 {
			fmt.Println("[DEBUG] Type HELLO détecté. Tentative de réponse...")
			// Note: Dans une vraie implémentation, on vérifierait la signature du serveur ici.
			// Pour l'instant, on répond simplement pour valider notre adresse.
			if currentPrivateKey != nil && currentName != "" {
				reply := makeHelloPacket(130, currentName, currentPrivateKey) // Type 130 = HelloReply
				// On reprend le même ID que la requête
				binary.BigEndian.PutUint32(reply[0:4], id)

				_, err := udpConn.WriteToUDP(reply, addr)
				if err != nil {
					fmt.Printf("Erreur envoi HelloReply: %v\n", err)
				} else {
					fmt.Printf("Répondu HelloReply au serveur (%s)\n", addr)
				}
			} else {
				fmt.Println("[DEBUG] Impossible de répondre : clé privée ou nom manquant.")
			}
		}
	}
}

// makeHelloPacket construit un paquet Hello ou HelloReply signé
func makeHelloPacket(msgType uint8, name string, key *ecdsa.PrivateKey) []byte {
	// Structure:
	// Header: Id (4), Type (1), Length (1)
	// Body: Extensions (4), Name (len(name))
	// Signature: (64)

	nameBytes := []byte(name)
	bodyLen := 4 + len(nameBytes) // Extensions (4 octets) + Nom
	totalLen := 6 + bodyLen + 64  // Header(6) + Body + Signature(64)

	buf := make([]byte, totalLen)

	// 1. Header
	// Id (aléatoire pour l'envoi initial)
	randId := make([]byte, 4)
	rand.Read(randId)
	copy(buf[0:4], randId)

	buf[4] = msgType
	buf[5] = uint8(bodyLen)

	// 2. Body
	// Extensions (32 bits, tout à 0 pour l'instant)
	binary.BigEndian.PutUint32(buf[6:10], 0)
	// Name
	copy(buf[10:], nameBytes)

	// 3. Signature
	// La signature couvre le header et le body (bytes 0 à 6+bodyLen)
	dataToSign := buf[:6+bodyLen]
	r, s, err := signData(dataToSign, key)
	if err == nil {
		sigOffset := 6 + bodyLen
		r.FillBytes(buf[sigOffset : sigOffset+32])
		s.FillBytes(buf[sigOffset+32 : sigOffset+64])
	} else {
		fmt.Printf("Erreur signature: %v\n", err)
	}

	return buf
}

// signData calcule la signature ECDSA (r, s)
func signData(data []byte, key *ecdsa.PrivateKey) (*big.Int, *big.Int, error) {
	hash := sha256.Sum256(data)
	return ecdsa.Sign(rand.Reader, key, hash[:])
}
