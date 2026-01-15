package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
)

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
