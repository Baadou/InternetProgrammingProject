package merkle

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

const (
	// Node type bytes as in the spec
	TypeChunk        = 0
	TypeDirectory    = 1
	TypeBigDirectory = 4
	TypeBig          = 3
)

// ChunkSize maximum payload for a chunk node
const ChunkSize = 1024

// Directory constraints
const (
	DirMaxEntries      = 16
	BigDirMinChildren  = 2
	BigDirMaxChildren  = 32
	BigNodeMinChildren = 2
	BigNodeMaxChildren = 32
	HashSize           = 32
	FilenameSize       = 32
	DirEntrySize       = FilenameSize + HashSize // 64
)

// HashDatum returns the SHA-256 hash of a datum (the full bytes of the datum).
func HashDatum(datum []byte) [32]byte {
	return sha256.Sum256(datum)
}

// PadFilename returns a 32-byte array with the filename (UTF-8) and zero padding
func PadFilename(name string) ([]byte, error) {
	if len(name) > FilenameSize {
		return nil, errors.New("filename too long")
	}
	buf := make([]byte, FilenameSize)
	copy(buf, []byte(name))
	return buf, nil
}

// BuildChunkDatum builds the datum bytes for a chunk node (type byte + data).
func BuildChunkDatum(data []byte) []byte {
	out := make([]byte, 1+len(data))
	out[0] = TypeChunk
	copy(out[1:], data)
	return out
}

// BuildBigDatum builds a Big node datum: type byte followed by concatenation of child hashes (each 32 bytes).
// children must be between 2 and 32.
func BuildBigDatum(childHashes [][32]byte) ([]byte, error) {
	n := len(childHashes)
	if n < BigNodeMinChildren || n > BigNodeMaxChildren {
		return nil, errors.New("invalid number of children for Big node")
	}
	out := make([]byte, 1+n*HashSize)
	out[0] = TypeBig
	offset := 1
	for _, h := range childHashes {
		copy(out[offset:offset+HashSize], h[:])
		offset += HashSize
	}
	return out, nil
}

// BuildDirectoryDatum builds a Directory node datum: type byte followed by n entries (0..16) each 64 bytes
// where each entry is 32 bytes filename (padded) then 32 bytes hash.
func BuildDirectoryDatum(entries map[string][32]byte) ([]byte, error) {
	if len(entries) > DirMaxEntries {
		return nil, errors.New("too many directory entries for Directory node")
	}
	out := make([]byte, 1+len(entries)*DirEntrySize)
	out[0] = TypeDirectory
	offset := 1
	for name, h := range entries {
		pad, err := PadFilename(name)
		if err != nil {
			return nil, err
		}
		copy(out[offset:offset+FilenameSize], pad)
		offset += FilenameSize
		copy(out[offset:offset+HashSize], h[:])
		offset += HashSize
	}
	return out, nil
}

// BuildBigDirectoryDatum builds a BigDirectory node: type byte followed by 2..32 child hashes (32 bytes each)
func BuildBigDirectoryDatum(childHashes [][32]byte) ([]byte, error) {
	n := len(childHashes)
	if n < BigDirMinChildren || n > BigDirMaxChildren {
		return nil, errors.New("invalid number of children for BigDirectory node")
	}
	out := make([]byte, 1+n*HashSize)
	out[0] = TypeBigDirectory
	offset := 1
	for _, h := range childHashes {
		copy(out[offset:offset+HashSize], h[:])
		offset += HashSize
	}
	return out, nil
}

// ParseDatum returns (typeByte, payload) or error
func ParseDatum(datum []byte) (byte, []byte, error) {
	if len(datum) < 1 {
		return 0, nil, errors.New("datum empty")
	}
	typ := datum[0]
	payload := datum[1:]
	return typ, payload, nil
}

// Helpers to extract entries from Directory datum
func ParseDirectoryEntries(datum []byte) (map[string][32]byte, error) {
	typ, payload, err := ParseDatum(datum)
	if err != nil {
		return nil, err
	}
	if typ != TypeDirectory {
		return nil, errors.New("not a directory datum")
	}
	if len(payload)%DirEntrySize != 0 {
		return nil, errors.New("directory payload size invalid")
	}
	n := len(payload) / DirEntrySize
	entries := make(map[string][32]byte, n)
	for i := 0; i < n; i++ {
		start := i * DirEntrySize
		nameBytes := bytes.TrimRight(payload[start:start+FilenameSize], "\x00")
		var h [32]byte
		copy(h[:], payload[start+FilenameSize:start+DirEntrySize])
		entries[string(nameBytes)] = h
	}
	return entries, nil
}

// ParseChildHashes parses a Big or BigDirectory datum payload into slice of [32]byte
func ParseChildHashes(datum []byte) ([][32]byte, error) {
	typ, payload, err := ParseDatum(datum)
	if err != nil {
		return nil, err
	}
	if typ != TypeBig && typ != TypeBigDirectory {
		return nil, errors.New("not a big/bigdir datum")
	}
	if len(payload)%HashSize != 0 {
		return nil, errors.New("payload not multiple of hash size")
	}
	n := len(payload) / HashSize
	out := make([][32]byte, n)
	for i := 0; i < n; i++ {
		start := i * HashSize
		copy(out[i][:], payload[start:start+HashSize])
	}
	return out, nil
}

// Uint32ToBytes helper (used if needed)
func Uint32ToBytes(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}
