package main

import (
	"net"
	"sync"
)

// --- CONGESTION CONTROL (Extension) ---
type CongestionControl struct {
	mu       sync.Mutex
	cwnd     float64 // Fenêtre de congestion
	ssthresh float64 // Seuil Slow Start
}

var ccMap = make(map[string]*CongestionControl)
var ccMutex sync.Mutex

// getCC récupère ou crée le contrôleur de congestion pour une adresse donnée
func getCC(addrStr string) *CongestionControl {
	ccMutex.Lock()
	defer ccMutex.Unlock()

	// On utilise l'IP comme clé (simplification)
	host, _, _ := net.SplitHostPort(addrStr)
	if cc, ok := ccMap[host]; ok {
		return cc
	}

	cc := &CongestionControl{
		cwnd:     1.0,  // Départ prudent (Slow Start)
		ssthresh: 64.0, // Seuil initial arbitraire
	}
	ccMap[host] = cc
	return cc
}
