package src

import (
	"crypto/ecdsa"
	"net"
	"sync"
	"time"
)

// URL du serveur central et adresse UDP
const ServerURL = "https://jch.irif.fr:8443"
const ServerUDPAddr = "jch.irif.fr:8443"

// Session locale: socket UDP courant + identité chargée (clé privée + nom)
var UdpConn *net.UDPConn
var CurrentPrivateKey *ecdsa.PrivateKey
var CurrentName string

// Partage de fichiers: stockage Merkle local (hash -> données) + racine publiée
var database = make(map[string][]byte)
var dbMutex sync.RWMutex
var RootHash []byte

// Requêtes/réponses UDP en attente (download, root, hello reply, etc.)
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
var DebugMode = false

// Flag de test: désactiver le serveur central pour tester les relais uniquement
var UseServerNAT = true

// Gestion du rafraîchissement automatique (Keep-Alive)
var KeepAliveStop chan struct{}
var KeepAliveMutex sync.Mutex

// Suivi des sessions UDP actives (keepalive périodique par pair)
var peerKeepAlive = make(map[string]chan struct{})
var peerKeepAliveMutex sync.Mutex

// Extension
var relai = 1

// Associations et état de présence par pair
var addrToPeerName = make(map[string]string) // Association apprise via Hello: "ip:port" -> nom
var addrToPeerMutex sync.RWMutex

var peerLastResponse = make(map[string]time.Time) // Dernier message reçu pour détecter expiration
var peerResponseMutex sync.RWMutex

var disconnectedPeers = make(map[string]bool) // Blacklist des pairs déconnectés manuellement
var disconnectedMutex sync.RWMutex

// --- CONGESTION CONTROL (Extension) ---
type CongestionControl struct {
	mu       sync.Mutex
	cwnd     float64 // Fenêtre de congestion
	ssthresh float64 // Seuil Slow Start
}

var ccMap = make(map[string]*CongestionControl)
var ccMutex sync.Mutex
