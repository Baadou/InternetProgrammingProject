package src

import (
	"crypto/ecdsa"
	"net"
	"sync"
	"time"
)

// URL du serveur central (à adapter selon votre configuration)
const ServerURL = "https://jch.irif.fr:8443"
const ServerUDPAddr = "jch.irif.fr:8443"

// Variables globales pour gérer l'état et la connexion UDP
var UdpConn *net.UDPConn
var CurrentPrivateKey *ecdsa.PrivateKey
var CurrentName string

// Base de données en mémoire pour le Merkle Tree : Hash (string) -> Data (bytes)
var database = make(map[string][]byte)
var dbMutex sync.RWMutex
var RootHash []byte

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
var DebugMode = false

// Gestion du rafraîchissement automatique (Keep-Alive)
var KeepAliveStop chan struct{}
var KeepAliveMutex sync.Mutex

var peerKeepAlive = make(map[string]chan struct{})
var peerKeepAliveMutex sync.Mutex

// Associe une adresse UDP "ip:port" à un nom de pair appris via Hello (utile pour vérifier signatures type 5)
var addrToPeerName = make(map[string]string)
var addrToPeerMutex sync.RWMutex

// Suivi des réponses (timeout detection)
var peerLastResponse = make(map[string]time.Time)
var peerResponseMutex sync.RWMutex

// Pairs manuellement déconnectés (blacklist)
var disconnectedPeers = make(map[string]bool)
var disconnectedMutex sync.RWMutex

// --- CONGESTION CONTROL (Extension) ---
type CongestionControl struct {
	mu       sync.Mutex
	cwnd     float64 // Fenêtre de congestion
	ssthresh float64 // Seuil Slow Start
}

var ccMap = make(map[string]*CongestionControl)
var ccMutex sync.Mutex

// Variable pour le test de démonstration
var UseServerNAT = true
