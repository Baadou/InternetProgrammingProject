package main

import (
	"fmt"
	"strings"
)

// --- FONCTIONS AUXILIAIRES ---

// logDebug affiche un message seulement si le mode debug est activé
func logDebug(format string, v ...interface{}) {
	if debugMode {
		fmt.Printf(format, v...)
	}
}

// parseCommandLine découpe la ligne de commande en respectant les guillemets
func parseCommandLine(input string) []string {
	var args []string
	var current strings.Builder
	inQuote := false

	for _, r := range input {
		if r == '"' {
			inQuote = !inQuote
			continue
		}
		if (r == ' ' || r == '\t') && !inQuote {
			if current.Len() > 0 {
				args = append(args, current.String())
				current.Reset()
			}
		} else {
			current.WriteRune(r)
		}
	}
	if current.Len() > 0 {
		args = append(args, current.String())
	}
	return args
}
