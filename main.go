package main

import (
	"bufio"
	"crypto/ecdsa"
	"fmt"
	"net"
	"os"
	"projet_protocole/src"
	"strconv"
	"strings"
	"time"
)

func printHelp() {
	fmt.Println("\n📚  COMMANDES DISPONIBLES :")
	fmt.Println("  👥  peers            : Voir les pairs connectés au serveur")
	fmt.Println("  📝  register <nom>   : Créer une identité et s'enregistrer")
	fmt.Println("  📦  share <dossier>  : Partager un dossier local")
	fmt.Println("  ⬇️   download <...>   : Télécharger (usage: nom [remote_path] local_path)")
	fmt.Println("  📂  list             : Voir mes fichiers partagés")
	fmt.Println("  🔍  ls <nom>         : Voir les fichiers d'un pair")
	fmt.Println("  🔗  connect <nom>    : Établir une connexion P2P avec un pair")
	fmt.Println("  🔌  disconnect <nom> : Se déconnecter d'un pair (arrête le KeepAlive)")
	fmt.Println("  🧪 nattest          : Tester sans serveur (relais uniquement ON/OFF)")
	fmt.Println("  🐞  debug            : Mode bavard (ON/OFF)")
	fmt.Println("  🚪  exit             : Quitter le programme")
	fmt.Println()
}

func main() {
	reader := bufio.NewReader(os.Stdin)

	fmt.Println("Client P2P démarré.")
	printHelp()

	// Démarrer l'écoute UDP sur un port aléatoire
	var err error
	src.UdpConn, err = net.ListenUDP("udp", &net.UDPAddr{IP: nil, Port: 0})
	if err != nil {
		fmt.Printf("❌ Erreur démarrage UDP: %v\n", err)
		return
	}
	fmt.Printf("📡  Client prêt. Écoute UDP sur %s\n", src.UdpConn.LocalAddr().String())
	go src.HandleUDP() // Goroutine pour gérer les messages entrants (Hello du serveur)

	for {
		fmt.Print("\n💻 P2P-Shell > ")
		input, err := reader.ReadString('\n')
		if err != nil {
			break // Fin de fichier (Ctrl+D)
		}

		input = strings.TrimSpace(input)
		parts := src.ParseCommandLine(input)
		if len(parts) == 0 {
			continue
		}

		command := parts[0]

		switch command {
		case "peers":
			peers, err := src.GetPeerList()
			if err != nil {
				fmt.Printf("⚠️ Erreur annuaire : %v\n", err)
			} else {
				fmt.Println("🌍  ANNUAIRE DU RÉSEAU :")
				fmt.Println("------------------------------------------------")
				for _, p := range peers {
					if p == "" {
						continue
					}
					// Vérifier avec qui on est connecté
					activeAddr := src.GetActivePeerAddr(p)

					status := "⚪ (Déconnecté)"
					if activeAddr != nil {
						status = fmt.Sprintf("🟢 CONNECTÉ [%s]", activeAddr.String())
						if src.IsPeerRelay(p) {
							status += " 🛡️ [RELAIS]"
						}
					} else if p == src.CurrentName {
						status = "👤 (Moi)"
					}
					// Récupérer et afficher les adresses
					addrs, err := src.GetPeerAddresses(p)
					if err != nil {
						status += "\n   🌍 IP  : ❓ (Inconnu)"
					} else {
						status += fmt.Sprintf("\n   🌍 IP  : [%s]", strings.Join(addrs, "], ["))
					}
					// keys, err := src.GetPeerKey(p)
					// if err != nil {
					// 	status += "\n   🔑 Clés : ❓ (Inconnu)"
					// } else {
					// 	status += fmt.Sprintf("\n   🔑 Clés : %x", keys)
					// }
					status += "\n----------------------------------------------"
					fmt.Printf(" • %-20s %s\n", p, status)
				}
				fmt.Printf("Total connectés UDP : %d\n", src.CountActivePeers())
			}
		case "register":
			if len(parts) < 2 {
				fmt.Println("❌  Usage: register <nom>")
				continue
			}
			name := strings.Join(parts[1:], " ")
			fmt.Printf("🛠   Génération des clés cryptographiques pour '%s'...\n", name)
			// 1. Générer la paire de clés ECDSA
			privateKey, err := src.GeneratePrivateKey()
			if err != nil {
				fmt.Printf("❌  Erreur de génération : %v\n", err)
				continue
			}

			// 2. Extraire et formater la clé publique en 64 octets
			publicKey := privateKey.Public().(*ecdsa.PublicKey)
			formattedKey := src.EncodePublicKey(publicKey)

			fmt.Printf("📨  Envoi de l'inscription pour '\033[1m%s\033[0m'...\n", name)

			// 3. S'enregistrer auprès du serveur
			err = src.RegisterKey(name, formattedKey)
			if err != nil {
				fmt.Printf("❌  Erreur d'enregistrement : %v\n", err)
			} else {
				fmt.Printf("✅  Succès ! Identité créée.\n")

				// Mise à jour de l'état global pour le handler UDP
				src.CurrentPrivateKey = privateKey
				src.CurrentName = name

				// 4. Envoyer le Hello UDP au serveur pour enregistrer l'IP
				src.SendHelloToServer(name, privateKey)
				// 5. Vérification automatique (Test NAT/Box)
				fmt.Println("🕵️   Test de visibilité NAT (Attente 2s)...")
				time.Sleep(2 * time.Second) // Laisser le temps au serveur de répondre Hello et à nous de répondre HelloReply

				addrs, err := src.GetPeerAddresses(name)
				if err != nil || len(addrs) == 0 {
					fmt.Println("⚠️   ATTENTION : Le serveur ne voit pas votre IP.")
					fmt.Println("     -> Vérifiez votre pare-feu/Box qui bloque probablement le 'Hello' du serveur.")
				} else {
					fmt.Printf("✅  SUCCÈS ! Le serveur vous voit avec l'adresse : %v\n", addrs)
					fmt.Println("    (Si cette IP est différente de votre IP locale, le NAT traversal fonctionne).")
				}

				// 6. Lancer le rafraîchissement automatique (Keep-Alive)
				src.KeepAliveMutex.Lock()
				if src.KeepAliveStop != nil {
					close(src.KeepAliveStop) // Arrêter l'ancien ticker si on se ré-enregistre
				}
				src.KeepAliveStop = make(chan struct{})
				go func(name string, key []byte, priv *ecdsa.PrivateKey, stop <-chan struct{}) {
					// Keepalive UDP serveur (géré par EnsurePeerKeepAlive maintenant)
					host, portStr, _ := net.SplitHostPort(src.ServerUDPAddr)
					port, _ := strconv.Atoi(portStr)
					ips, _ := net.LookupIP(host)
					for _, ip := range ips {
						serverAddr := &net.UDPAddr{IP: ip, Port: port}
						src.EnsurePeerKeepAlive(serverAddr)
					}

					// Keepalive HTTP (rafraîchissement avant expiration)
					httpTicker := time.NewTicker(25 * time.Minute)
					defer httpTicker.Stop()

					for {
						select {
						case <-httpTicker.C:
							src.LogDebug("[Auto-Refresh] Rafraîchissement de l'enregistrement pour %s...\n", name)
							_ = src.RegisterKey(name, key)
							src.SendHelloToServer(name, priv)

						case <-stop:
							return
						}
					}
				}(name, formattedKey, privateKey, src.KeepAliveStop)

				src.KeepAliveMutex.Unlock()
			}
		case "share":
			if len(parts) < 2 {
				fmt.Println("❌  Usage: share <chemin_dossier>")
				continue
			}
			path := strings.Join(parts[1:], " ")
			fmt.Printf("📦  Analyse et indexation de '%s'...\n", path)
			hash, err := src.IndexDirectory(path)
			if err != nil {
				fmt.Printf("❌  Erreur d'indexation : %v\n", err)
			} else {
				src.RootHash = hash
				fmt.Printf("✅  Succès ! Dossier partagé.\n		🔑 Root Hash : %x\n", src.RootHash)
			}
		case "download":
			if len(parts) < 3 {
				fmt.Println("❌  Usage: download <nom_pair> [chemin_distant] <destination_locale>")
				continue
			}
			peerName := parts[1]
			var remotePath, localDest string

			if len(parts) == 3 {
				// Téléchargement complet : download <peer> <dest>
				localDest = parts[2]
				fmt.Printf("⬇️   Démarrage téléchargement COMPLET de %s vers %s...\n", peerName, localDest)
				err = src.StartDownload(peerName, "", localDest)
			} else {
				// Téléchargement partiel : download <peer> <remote> <dest>
				remotePath = parts[2]
				localDest = parts[3]
				fmt.Printf("⬇️   Démarrage téléchargement FICHIER '%s' de %s vers %s...\n", remotePath, peerName, localDest)
				err = src.StartDownload(peerName, remotePath, localDest)
			}

			if err != nil {
				fmt.Printf("❌  Erreur de téléchargement : %v\n", err)
			} else {
				fmt.Println("🎉  Téléchargement terminé avec succès.")
			}
		case "list":
			if src.RootHash == nil {
				fmt.Println("⚠️   Aucun dossier partagé. Faites 'share <dossier>' d'abord.")
				continue
			}
			fmt.Println("📂  CONTENU PARTAGÉ LOCALEMENT :")
			src.PrintMerkleTree(src.RootHash, "")
		case "ls":
			if len(parts) < 2 {
				fmt.Println("❌  Usage: ls <nom_pair>")
				continue
			}
			peerName := strings.Join(parts[1:], " ")
			fmt.Printf("📂  Récupération de la liste des fichiers de %s...\n", peerName)
			err := src.ListRemoteFiles(peerName)
			if err != nil {
				fmt.Printf("❌  Erreur : %v\n", err)
			}
		case "debug":
			src.DebugMode = !src.DebugMode
			if src.DebugMode {
				fmt.Println("🐞	Mode debug ACTIVÉ.")
			} else {
				fmt.Println("🐞	Mode debug DÉSACTIVÉ.")
			}
		case "help":
			printHelp()
		case "exit", "quit":
			fmt.Println("👋  Arrêt du client. À bientôt !")
			return
		case "connect":
			if len(parts) < 2 {
				fmt.Println("❌ Usage: connect <Nom_du_Pair>") // Changement: Nom au lieu d'IP
				continue
			}
			targetName := parts[1]

			// 0. Vérifier qu'on est enregistré
			if src.CurrentName == "" || src.CurrentPrivateKey == nil {
				fmt.Println("❌ Vous devez d'abord vous enregistrer avec 'register <nom>'")
				continue
			}

			// 1. Vérifier si on est déjà connecté
			if addr := src.GetActivePeerAddr(targetName); addr != nil {
				fmt.Printf("⚡ Déjà connecté à %s (%s).\n", targetName, addr.String())
				continue
			}

			// 2. Récupérer les adresses via le serveur (HTTP)
			fmt.Printf("🔍 Recherche des adresses de '%s'...\n", targetName)
			addrs, err := src.GetPeerAddresses(targetName)
			if err != nil || len(addrs) == 0 {
				fmt.Printf("❌ Impossible de trouver %s sur le serveur.\n", targetName)
				continue
			}

			// Conversion en UDPAddr
			var targets []*net.UDPAddr
			for _, addrStr := range addrs {
				if resolved, err := net.ResolveUDPAddr("udp", addrStr); err == nil {
					targets = append(targets, resolved)
				}
			}

			// 3. Lancer la "Grosse Bertha" (NAT Traversal / Relais)
			fmt.Printf("🔄 Tentative de connexion (NAT/Relais) vers %s...\n", targetName)
			finalAddr, err := src.ConnectToAny(targets) // C'est ici que le Type 4 (Relais) est envoyé si besoin

			if err != nil {
				fmt.Printf("❌ Échec de la connexion : %v\n", err)
			} else {
				// 4. Succès : On verrouille la connexion
				// Le handshake Hello/HelloReply a déjà été fait par ConnectToAny
				src.EnsurePeerKeepAlive(finalAddr) // On garde la ligne ouverte !

				// On force l'association Nom <-> IP immédiatement pour que 'ls' marche tout de suite
				src.RememberPeerNameForAddr(finalAddr, targetName)

				fmt.Printf("✅ CONNECTÉ ! Tunnel établi avec %s [%s]\n", targetName, finalAddr.String())
			}
		case "nattest":
			fmt.Println("🔬 Démarrage du test de NAT traversal vers serveur intermédiaire...")
			src.UseServerNAT = !src.UseServerNAT
			if src.UseServerNAT {
				fmt.Println("Serveur par défaut actif pour le NAT traversal.")
			} else {
				fmt.Println("Serveur par défaut désactivé pour le NAT traversal.")
			}
		case "disconnect":
			if len(parts) < 2 {
				fmt.Println("❌ Usage: disconnect <Nom_du_Pair>")
				continue
			}
			targetName := parts[1]

			// Appel de la fonction qu'on vient de créer
			stoppedCount := src.DisconnectPeer(targetName)

			if stoppedCount > 0 {
				fmt.Printf("🔌 Déconnexion réussie de %s (%d tunnels fermés).\n", targetName, stoppedCount)
				// Optionnel : On peut aussi retirer l'association Nom <-> IP pour nettoyer
				// Mais ce n'est pas obligatoire, le KeepAlive est le plus important.
			} else {
				fmt.Printf("⚠️  Aucune connexion active trouvée pour '%s'.\n", targetName)
			}
		default:
			fmt.Println("❓  Commande inconnue. Tapez 'help'.")
		}
	}
}
