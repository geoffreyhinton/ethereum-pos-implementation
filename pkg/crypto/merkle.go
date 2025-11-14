package crypto

import (
	"crypto/sha256"
	"fmt"

	"github.com/geoffreyhinton/ethereum-pos-implementation/pkg/types"
)

// MerkleProof represents a Merkle branch proof
type MerkleProof = types.MerkleProof

// VerifyMerkleProof verifies that a leaf is part of a merkle tree
//
// Parameters:
//   - leaf: The leaf node to verify
//   - proof: The merkle branch proof
//   - index: The generalized index of the leaf in the tree
//   - root: The expected merkle root
//
// Returns true if the proof is valid
func VerifyMerkleProof(
	leaf types.Hash32,
	proof MerkleProof,
	index uint64,
	root types.Hash32,
) bool {
	computedHash := leaf

	for i, proofElement := range proof {
		// Determine if current node is left or right child
		// by checking the i-th bit of the index
		if (index>>i)&1 == 0 {
			// Current node is left child
			computedHash = hashPair(computedHash, proofElement)
		} else {
			// Current node is right child
			computedHash = hashPair(proofElement, computedHash)
		}
	}

	return computedHash == root
}

// hashPair hashes two 32-byte values together
func hashPair(left, right types.Hash32) types.Hash32 {
	hasher := sha256.New()
	hasher.Write(left[:])
	hasher.Write(right[:])

	var result types.Hash32
	hasher.Sum(result[:0])
	return result
}

// HashTreeRoot computes the merkle root of a list of values
func HashTreeRoot(values []types.Hash32) types.Hash32 {
	if len(values) == 0 {
		return types.Hash32{}
	}

	if len(values) == 1 {
		return values[0]
	}

	// Pad to next power of 2
	size := nextPowerOfTwo(len(values))
	padded := make([]types.Hash32, size)
	copy(padded, values)

	// Bottom-up merkleization
	for size > 1 {
		for i := 0; i < size/2; i++ {
			padded[i] = hashPair(padded[i*2], padded[i*2+1])
		}
		size /= 2
	}

	return padded[0]
}

// nextPowerOfTwo returns the next power of 2 >= n
func nextPowerOfTwo(n int) int {
	if n == 0 {
		return 1
	}
	n--
	n |= n >> 1
	n |= n >> 2
	n |= n >> 4
	n |= n >> 8
	n |= n >> 16
	n |= n >> 32
	n++
	return n
}

// GeneralizedIndex represents a position in a merkle tree
type GeneralizedIndex uint64

// GetProofIndices returns the indices needed for a merkle proof
func GetProofIndices(index GeneralizedIndex) []GeneralizedIndex {
	var indices []GeneralizedIndex

	for index > 1 {
		// Add sibling index
		if index%2 == 0 {
			indices = append(indices, index+1)
		} else {
			indices = append(indices, index-1)
		}
		// Move to parent
		index = index / 2
	}

	return indices
}

// Example: Verify sync committee proof from beacon state
// State tree structure:
//   - Index 54: current_sync_committee
//   - Index 55: next_sync_committee
func VerifySyncCommitteeProof(
	committeeRoot types.Hash32,
	proof MerkleProof,
	isNext bool,
	stateRoot types.Hash32,
) error {
	var index uint64
	if isNext {
		index = 55 // next_sync_committee index
	} else {
		index = 54 // current_sync_committee index
	}

	if !VerifyMerkleProof(committeeRoot, proof, index, stateRoot) {
		return fmt.Errorf("invalid sync committee proof")
	}

	return nil
}
