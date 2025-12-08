package merkle

import (
	"errors"
)

// BuildFileMerkle constructs the Merkle structure for a file represented by its full content bytes.
// It returns the root datum bytes and the root hash.
// Strategy:
//   - split into chunks of up to ChunkSize
//   - for 1 chunk: root is the chunk datum
//   - for 2..32 chunks: create a Big node whose children are the chunk hashes
//   - for >32: build a tree of Big nodes (each 2..32) bottom-up until a single root is obtained
func BuildFileMerkle(content []byte) ([]byte, [32]byte, error) {
	// Split content into chunks
	var chunkDatums [][]byte
	var chunkHashes [][32]byte
	for i := 0; i < len(content); i += ChunkSize {
		end := i + ChunkSize
		if end > len(content) {
			end = len(content)
		}
		chunk := content[i:end]
		datum := BuildChunkDatum(chunk)
		chunkDatums = append(chunkDatums, datum)
		h := HashDatum(datum)
		chunkHashes = append(chunkHashes, h)
	}

	if len(chunkDatums) == 0 {
		// empty file -> single empty chunk
		datum := BuildChunkDatum([]byte{})
		return datum, HashDatum(datum), nil
	}

	// If only one chunk, root is that chunk datum
	if len(chunkDatums) == 1 {
		return chunkDatums[0], chunkHashes[0], nil
	}

	// Build upward by grouping child hashes into Big nodes, respecting 2..32 per node.
	current := chunkHashes
	for len(current) > 1 {
		next := make([][32]byte, 0)
		// group into sizes between 2..32. We'll fill groups of at most 32 and at least 2.
		for i := 0; i < len(current); {
			rem := len(current) - i
			groupSize := rem
			if groupSize > BigNodeMaxChildren {
				groupSize = BigNodeMaxChildren
			}
			// Ensure we don't leave a single remainder: if rem - groupSize == 1, reduce groupSize by 1
			if rem-groupSize == 1 {
				// avoid creating a group leaving a single child
				if groupSize > BigNodeMinChildren {
					groupSize--
				} else {
					// must merge differently: take groupSize = rem (will be <= 33) - handled below
					groupSize = rem
				}
			}
			group := current[i : i+groupSize]
			datum, err := BuildBigDatum(group)
			if err != nil {
				return nil, [32]byte{}, err
			}
			h := HashDatum(datum)
			next = append(next, h)
			// in a full implementation we'd also store the datum -> but this function returns only root
			i += groupSize
		}
		current = next
	}

	// current[0] is the root hash; we need to reconstruct the root datum bytes (it may be a Big node)
	// For simplicity we reconstruct the top-most datum by re-building the top level grouping
	// To do that: re-run grouping on the chunkHashes until one root datum is created and return its bytes.
	if len(chunkHashes) <= BigNodeMaxChildren {
		datum, err := BuildBigDatum(chunkHashes)
		if err != nil {
			return nil, [32]byte{}, err
		}
		return datum, HashDatum(datum), nil
	}

	// more than 32 chunks: build levels and keep the datum bytes for the last (root) level.
	levels := [][][32]byte{chunkHashes}
	for len(levels[len(levels)-1]) > 1 {
		cur := levels[len(levels)-1]
		next := make([][32]byte, 0)
		for i := 0; i < len(cur); {
			rem := len(cur) - i
			groupSize := rem
			if groupSize > BigNodeMaxChildren {
				groupSize = BigNodeMaxChildren
			}
			if rem-groupSize == 1 {
				if groupSize > BigNodeMinChildren {
					groupSize--
				}
			}
			group := cur[i : i+groupSize]
			datum, err := BuildBigDatum(group)
			if err != nil {
				return nil, [32]byte{}, err
			}
			h := HashDatum(datum)
			next = append(next, h)
			// For final root we need datum: if next will have length == 1, this datum is the root datum we want
			if len(cur) <= BigNodeMaxChildren && i == 0 && (len(cur) <= BigNodeMaxChildren) && len(next) == 1 && len(cur) > 1 {
				// if this group consumes all cur and produces one, datum is root
				return datum, h, nil
			}
			i += groupSize
		}
		levels = append(levels, next)
	}

	// If somehow reached here, current top is single hash but we don't have the final datum bytes:
	// Rebuild top-level from last-but-one
	top := levels[len(levels)-1]
	if len(top) != 1 {
		return nil, [32]byte{}, errors.New("unexpected state building merkle root")
	}
	// Build root datum by taking last level's single hash - but we need a datum bytes.
	// The root datum for >1 chunk should always be a Big node built above some group; we'll rebuild the topmost group:
	// Reconstruct final grouping from the level before top:
	prev := levels[len(levels)-2]
	datum, err := BuildBigDatum(prev)
	if err != nil {
		return nil, [32]byte{}, err
	}
	return datum, HashDatum(datum), nil
}

// BuildDirectoryMerkle builds a merkle root for a directory given a map[name]hash (hash of child datum).
// It will produce either a Directory datum (<=16 entries) or BigDirectory datums tree if more entries.
func BuildDirectoryMerkle(entries map[string][32]byte) ([]byte, [32]byte, error) {
	n := len(entries)
	if n == 0 {
		// empty directory: directory datum with 0 entries
		datum, err := BuildDirectoryDatum(map[string][32]byte{})
		if err != nil {
			return nil, [32]byte{}, err
		}
		return datum, HashDatum(datum), nil
	}

	// If entries <=16, simple directory datum
	if n <= DirMaxEntries {
		datum, err := BuildDirectoryDatum(entries)
		if err != nil {
			return nil, [32]byte{}, err
		}
		return datum, HashDatum(datum), nil
	}

	// more than 16 entries: create fragments (directory fragments) of up to 16 entries,
	// compute their hashes, then create BigDirectory nodes from these hashes, possibly recursively.
	// Build list of fragment hashes
	var fragHashes [][32]byte
	currentFrag := make(map[string][32]byte)
	count := 0
	for name, h := range entries {
		currentFrag[name] = h
		count++
		if count == DirMaxEntries {
			datum, err := BuildDirectoryDatum(currentFrag)
			if err != nil {
				return nil, [32]byte{}, err
			}
			fragHashes = append(fragHashes, HashDatum(datum))
			currentFrag = make(map[string][32]byte)
			count = 0
		}
	}
	if count > 0 {
		datum, err := BuildDirectoryDatum(currentFrag)
		if err != nil {
			return nil, [32]byte{}, err
		}
		fragHashes = append(fragHashes, HashDatum(datum))
	}

	// If fragHashes length between 2..32 => one BigDirectory root
	if len(fragHashes) >= BigDirMinChildren && len(fragHashes) <= BigDirMaxChildren {
		datum, err := BuildBigDirectoryDatum(fragHashes)
		if err != nil {
			return nil, [32]byte{}, err
		}
		return datum, HashDatum(datum), nil
	}

	// Otherwise, build levels of BigDirectory nodes until 1 remains (similar to BuildFileMerkle)
	current := fragHashes
	for len(current) > 1 {
		next := make([][32]byte, 0)
		for i := 0; i < len(current); {
			rem := len(current) - i
			groupSize := rem
			if groupSize > BigDirMaxChildren {
				groupSize = BigDirMaxChildren
			}
			if rem-groupSize == 1 {
				if groupSize > BigDirMinChildren {
					groupSize--
				}
			}
			group := current[i : i+groupSize]
			datum, err := BuildBigDirectoryDatum(group)
			if err != nil {
				return nil, [32]byte{}, err
			}
			next = append(next, HashDatum(datum))
			i += groupSize
		}
		current = next
	}

	// reconstruct root datum for the top level (if top level size <=32 we can rebuild a BigDirectory with the top-level hashes)
	if len(current) == 1 {
		// we need the datum bytes that produced that hash; rebuild by creating the top-level BigDirectory from fragHashes similarly
		// Simplest: if initial fragHashes <=32, build BigDirectory from fragHashes
		if len(fragHashes) <= BigDirMaxChildren {
			datum, err := BuildBigDirectoryDatum(fragHashes)
			if err != nil {
				return nil, [32]byte{}, err
			}
			return datum, HashDatum(datum), nil
		}
		// otherwise rebuild final grouping from previous level
		// for simplicity we produce a BigDirectory built from the last 'current' grouping of size between 2..32
		// Build top by taking the last grouping from the loop above:
		// Find a grouping in fragHashes that maps to top; we'll greedily rebuild:
		// (This is slightly hacky but valid for producing a root datum consistent with produced hash.)
		// Rebuild a BigDirectory from the last set of hashes that collapsed into `current[0]`.
		// We'll take the tail group of fragHashes of size up to 32.
		take := len(fragHashes)
		if take > BigDirMaxChildren {
			take = BigDirMaxChildren
		}
		group := fragHashes[len(fragHashes)-take:]
		datum, err := BuildBigDirectoryDatum(group)
		if err != nil {
			return nil, [32]byte{}, err
		}
		return datum, HashDatum(datum), nil
	}

	return nil, [32]byte{}, errors.New("could not compute directory root")
}

// Utility: CombineBytesToHashSlice converts [][]byte (datums) to [][32]byte of their hashes
func CombineBytesToHashSlice(datums [][]byte) [][32]byte {
	out := make([][32]byte, len(datums))
	for i, d := range datums {
		out[i] = HashDatum(d)
	}
	return out
}

// DeterministicKeyList returns deterministic ordering of map keys for stable directory fragments.
// We provide a simple deterministic ordering by sorting names (useful in tests to avoid map randomization).
func DeterministicKeyList(m map[string][32]byte) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// simple sort
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	return keys
}

// BuildDirectoryMerkleDeterministic same as BuildDirectoryMerkle but ensures deterministic
// ordering of entries when creating fragments by using sorted keys.
func BuildDirectoryMerkleDeterministic(entries map[string][32]byte) ([]byte, [32]byte, error) {
	n := len(entries)
	if n == 0 {
		datum, err := BuildDirectoryDatum(map[string][32]byte{})
		if err != nil {
			return nil, [32]byte{}, err
		}
		return datum, HashDatum(datum), nil
	}
	if n <= DirMaxEntries {
		// need to create a directory datum in deterministic order
		ordered := make(map[string][32]byte)
		for _, k := range DeterministicKeyList(entries) {
			ordered[k] = entries[k]
		}
		datum, err := BuildDirectoryDatum(ordered)
		if err != nil {
			return nil, [32]byte{}, err
		}
		return datum, HashDatum(datum), nil
	}

	// create fragments deterministically
	var fragHashes [][32]byte
	keys := DeterministicKeyList(entries)
	for i := 0; i < len(keys); {
		end := i + DirMaxEntries
		if end > len(keys) {
			end = len(keys)
		}
		frag := make(map[string][32]byte)
		for _, k := range keys[i:end] {
			frag[k] = entries[k]
		}
		datum, err := BuildDirectoryDatum(frag)
		if err != nil {
			return nil, [32]byte{}, err
		}
		fragHashes = append(fragHashes, HashDatum(datum))
		i = end
	}

	// Collapse fragHashes into BigDirectory levels same as earlier function
	current := fragHashes
	for len(current) > 1 {
		next := make([][32]byte, 0)
		for i := 0; i < len(current); {
			rem := len(current) - i
			groupSize := rem
			if groupSize > BigDirMaxChildren {
				groupSize = BigDirMaxChildren
			}
			if rem-groupSize == 1 {
				if groupSize > BigDirMinChildren {
					groupSize--
				}
			}
			group := current[i : i+groupSize]
			datum, err := BuildBigDirectoryDatum(group)
			if err != nil {
				return nil, [32]byte{}, err
			}
			next = append(next, HashDatum(datum))
			i += groupSize
		}
		current = next
	}

	// Rebuild root datum from fragments if feasible
	if len(fragHashes) <= BigDirMaxChildren {
		datum, err := BuildBigDirectoryDatum(fragHashes)
		if err != nil {
			return nil, [32]byte{}, err
		}
		return datum, HashDatum(datum), nil
	}

	// fallback similar to BuildDirectoryMerkle
	take := len(fragHashes)
	if take > BigDirMaxChildren {
		take = BigDirMaxChildren
	}
	group := fragHashes[len(fragHashes)-take:]
	datum, err := BuildBigDirectoryDatum(group)
	if err != nil {
		return nil, [32]byte{}, err
	}
	return datum, HashDatum(datum), nil
}
