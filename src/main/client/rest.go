package client

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

// RestClient gère la communication avec le serveur REST.
type RestClient struct {
	BaseURL    string
	HttpClient *http.Client
}

// NewRestClient crée un nouveau client REST.
// Le serveur utilisant un certificat auto-signé, nous devons ignorer la vérification.
func NewRestClient(baseURL string) *RestClient {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	return &RestClient{
		BaseURL:    baseURL,
		HttpClient: &http.Client{Transport: tr},
	}
}

// RegisterPeer enregistre le pair sur le serveur en envoyant sa clé publique.
func (c *RestClient) RegisterPeer(name string, pubKey []byte) error {
	url := fmt.Sprintf("%s/peers/%s/key", c.BaseURL, name)
	req, err := http.NewRequest(http.MethodPut, url, bytes.NewReader(pubKey))
	if err != nil {
		return fmt.Errorf("création de la requête d'enregistrement échouée: %w", err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")

	resp, err := c.HttpClient.Do(req)
	if err != nil {
		return fmt.Errorf("requête d'enregistrement échouée: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("l'enregistrement a échoué avec le statut %d: %s", resp.StatusCode, string(body))
	}

	return nil
}

// GetPeerKey récupère la clé publique d'un pair.
func (c *RestClient) GetPeerKey(name string) ([]byte, error) {
	url := fmt.Sprintf("%s/peers/%s/key", c.BaseURL, name)
	resp, err := c.HttpClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("impossible de récupérer la clé pour %s, statut: %d", name, resp.StatusCode)
	}

	key, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if len(key) != 64 {
		return nil, fmt.Errorf("clé publique de taille invalide reçue: %d", len(key))
	}
	return key, nil
}

// GetPeerAddresses récupère les adresses UDP d'un pair.
func (c *RestClient) GetPeerAddresses(name string) ([]*net.UDPAddr, error) {
	url := fmt.Sprintf("%s/peers/%s/addresses", c.BaseURL, name)
	resp, err := c.HttpClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("impossible de récupérer les adresses pour %s, statut: %d", name, resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var addrs []*net.UDPAddr
	for _, line := range strings.Split(string(body), "\n") {
		if addr, err := net.ResolveUDPAddr("udp", line); err == nil {
			addrs = append(addrs, addr)
		}
	}
	return addrs, nil
}
