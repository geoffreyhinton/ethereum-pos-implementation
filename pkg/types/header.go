package types

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// BeaconBlockHeader represents a beacon block header
// Spec: https://github.com/ethereum/consensus-specs/blob/dev/specs/phase0/beacon-chain.md#beaconblockheader
type BeaconBlockHeader struct {
	Slot          Slot
	ProposerIndex ValidatorIndex
	ParentRoot    Hash32
	StateRoot     Hash32
	BodyRoot      Hash32
}

// HashTreeRoot computes the SSZ hash tree root of the header
// This is a simplified implementation for learning purposes
// Production code should use proper SSZ library
func (h *BeaconBlockHeader) HashTreeRoot() Hash32 {
	// In SSZ, BeaconBlockHeader has 5 fields, which requires 8 leaf nodes (next power of 2)
	// We'll use indices 8-12 for the 5 fields
	var leaves [16][32]byte

	// Index 8: Slot (little-endian uint64)
	binary.LittleEndian.PutUint64(leaves[8][:], uint64(h.Slot))

	// Index 9: ProposerIndex (little-endian uint64)
	binary.LittleEndian.PutUint64(leaves[9][:], uint64(h.ProposerIndex))

	// Index 10: ParentRoot
	leaves[10] = h.ParentRoot

	// Index 11: StateRoot
	leaves[11] = h.StateRoot

	// Index 12: BodyRoot
	leaves[12] = h.BodyRoot

	// Merkleize: hash pairs bottom-up
	hasher := sha256.New()

	// Layer 3: hash leaf pairs (8-9, 10-11, 12-13, 14-15)
	for i := 4; i < 8; i++ {
		hasher.Reset()
		hasher.Write(leaves[i*2][:])
		hasher.Write(leaves[i*2+1][:])
		hasher.Sum(leaves[i][:0])
	}

	// Layer 2: hash pairs (4-5, 6-7)
	for i := 2; i < 4; i++ {
		hasher.Reset()
		hasher.Write(leaves[i*2][:])
		hasher.Write(leaves[i*2+1][:])
		hasher.Sum(leaves[i][:0])
	}

	// Layer 1: hash pair (2-3)
	hasher.Reset()
	hasher.Write(leaves[2][:])
	hasher.Write(leaves[3][:])
	hasher.Sum(leaves[1][:0])

	return leaves[1]
}

// String returns a human-readable representation
func (h *BeaconBlockHeader) String() string {
	return fmt.Sprintf(
		"BeaconBlockHeader{Slot: %d, Proposer: %d, Parent: %s...}",
		h.Slot,
		h.ProposerIndex,
		h.ParentRoot.Hex()[:10],
	)
}

// Copy creates a deep copy of the header
func (h *BeaconBlockHeader) Copy() *BeaconBlockHeader {
	return &BeaconBlockHeader{
		Slot:          h.Slot,
		ProposerIndex: h.ProposerIndex,
		ParentRoot:    h.ParentRoot,
		StateRoot:     h.StateRoot,
		BodyRoot:      h.BodyRoot,
	}
}
