package main

import (
	"bufio"
	"crypto/ecdsa"
	"fmt"
	"net"
	"os"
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
