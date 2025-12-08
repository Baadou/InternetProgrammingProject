package main

import (
	"flag"
	"log"
	"os"
	"projet_protocole/src/main/client"
)

func main() {
	// Définition des flags pour la configuration en ligne de commande
	peerName := flag.String("name", "", "Nom unique du pair (obligatoire)")
	udpPort := flag.Int("port", 8080, "Port UDP pour l'écoute")
	sharedDir := flag.String("dir", "", "Dossier à partager (obligatoire)")
	flag.Parse()

	if *peerName == "" || *sharedDir == "" {
		log.Println("Usage: ./client -name <nom> -dir <dossier> [-port <port>]")
		flag.PrintDefaults()
		os.Exit(1)
	}

	// Création et initialisation du pair
	p, err := client.NewPeer(*peerName, *udpPort, *sharedDir)
	if err != nil {
		log.Fatalf("Erreur lors de la création du pair: %v", err)
	}

	// Démarrage du pair
	p.Start()
}
