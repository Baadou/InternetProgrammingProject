package src

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// RegisterKey envoie la requête PUT pour enregistrer la clé publique
func RegisterKey(name string, key []byte) error {
	url := fmt.Sprintf("%s/peers/%s/key", ServerURL, name)
	
	req, _ := http.NewRequest("PUT", url, bytes.NewBuffer(key))
	req.Header.Set("Content-Type", "application/octet-stream")
	
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("statut inattendu : %d", resp.StatusCode)
	}
	return nil
}

// GetPeerList envoie une requête GET pour obtenir les noms des pairs
func GetPeerList() ([]string, error) {
	resp, err := http.Get(ServerURL + "/peers/")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("statut inattendu : %d", resp.StatusCode)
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

// GetPeerKey récupère la clé brute de 64 octets d'un pair
func GetPeerKey(name string) ([]byte, error) {
	url := fmt.Sprintf("%s/peers/%s/key", ServerURL, name)
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("statut inattendu : %d", resp.StatusCode)
	}

	return io.ReadAll(resp.Body)
}

// GetPeerAddresses récupère les adresses IP:Port d'un pair
func GetPeerAddresses(name string) ([]string, error) {
	url := fmt.Sprintf("%s/peers/%s/addresses", ServerURL, name)
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("statut inattendu : %d", resp.StatusCode)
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
