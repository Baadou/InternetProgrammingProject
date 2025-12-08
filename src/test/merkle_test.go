package test

import (
	"bytes"
	. "projet_protocole/src/main/merkle"
	"testing"
)

func TestChunkDatumHashing(t *testing.T) {
	data := []byte("hello world")
	datum := BuildChunkDatum(data)
	h := HashDatum(datum)

	// Recompute: parse datum and recompute hash
	typ, payload, err := ParseDatum(datum)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	if typ != TypeChunk {
		t.Fatalf("expected chunk type")
	}
	if !bytes.Equal(payload, data) {
		t.Fatalf("payload mismatch")
	}

	h2 := HashDatum(datum)
	if h != h2 {
		t.Fatalf("hash not stable")
	}
}

func TestBuildSmallFileMerkle(t *testing.T) {
	content := bytes.Repeat([]byte("A"), 500) // < 1024 -> single chunk
	datum, rootHash, err := BuildFileMerkle(content)
	if err != nil {
		t.Fatalf("build error: %v", err)
	}
	typ, payload, err := ParseDatum(datum)
	if err != nil || typ != TypeChunk {
		t.Fatalf("expected chunk root")
	}
	if !bytes.Equal(payload, content) {
		t.Fatalf("content mismatch")
	}
	// hash should equal HashDatum(datum)
	h := HashDatum(datum)
	if h != rootHash {
		t.Fatalf("root hash mismatch")
	}
}

func TestBuildMultiChunkFileMerkle(t *testing.T) {
	// creates 2500 bytes -> 3 chunks (1024, 1024, 452)
	content := bytes.Repeat([]byte("B"), 2500)
	datum, rootHash, err := BuildFileMerkle(content)
	if err != nil {
		t.Fatalf("build error: %v", err)
	}
	typ, _, err := ParseDatum(datum)
	if err != nil {
		t.Fatalf("parse root error: %v", err)
	}
	if typ != TypeBig {
		t.Fatalf("expected top-level Big node for multi-chunk file, got type %d", typ)
	}
	// Ensure hash matches
	h := HashDatum(datum)
	if h != rootHash {
		t.Fatalf("root hash mismatch")
	}
}

func TestBuildDirectorySmall(t *testing.T) {
	// directory with 3 entries
	entries := map[string][32]byte{}
	entries["file1"] = HashDatum(BuildChunkDatum([]byte("a")))
	entries["file2"] = HashDatum(BuildChunkDatum([]byte("b")))
	entries["file3"] = HashDatum(BuildChunkDatum([]byte("c")))

	datum, rootHash, err := BuildDirectoryMerkleDeterministic(entries)
	if err != nil {
		t.Fatalf("build dir error: %v", err)
	}
	typ, _, err := ParseDatum(datum)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	if typ != TypeDirectory {
		t.Fatalf("expected Directory type, got %d", typ)
	}
	// parse entries and check counts
	parsed, err := ParseDirectoryEntries(datum)
	if err != nil {
		t.Fatalf("parse entries error: %v", err)
	}
	if len(parsed) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(parsed))
	}
	h := HashDatum(datum)
	if h != rootHash {
		t.Fatalf("root hash mismatch")
	}
}

func TestBuildLargeDirectoryMerkle(t *testing.T) {
	// create 100 entries to force many fragments and BigDirectory tree
	entries := map[string][32]byte{}
	for i := 0; i < 100; i++ {
		name := "f" + string('A'+(i%26)) + string(i%10+'0')
		entries[name] = HashDatum(BuildChunkDatum([]byte(name)))
	}
	datum, rootHash, err := BuildDirectoryMerkleDeterministic(entries)
	if err != nil {
		t.Fatalf("build large dir error: %v", err)
	}
	typ, _, err := ParseDatum(datum)
	if err != nil {
		t.Fatalf("parse root error: %v", err)
	}
	// root should be BigDirectory (or BigDirectory-like)
	if typ != TypeBigDirectory {
		t.Fatalf("expected TypeBigDirectory as root for large dir, got %d", typ)
	}
	if HashDatum(datum) != rootHash {
		t.Fatalf("root hash mismatch")
	}
}
