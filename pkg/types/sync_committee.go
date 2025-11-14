package types

import (
	"crypto/sha256"
	"fmt"
	"math/bits"

	"github.com/geoffreyhinton/ethereum-pos-implementation/pkg/params"
)

// SyncCommittee represents a committee of validators for light client sync
// Spec: https://github.com/ethereum/consensus-specs/blob/dev/specs/altair/beacon-chain.md#synccommittee
type SyncCommittee struct {
	Pubkeys         [params.SYNC_COMMITTEE_SIZE]BLSPubkey
	AggregatePubkey BLSPubkey
}

// HashTreeRoot computes the SSZ hash tree root
func (sc *SyncCommittee) HashTreeRoot() Hash32 {
	hasher := sha256.New()
	var padding [64 - params.BLS_PUBKEY_SIZE]byte
	var hashes [params.SYNC_COMMITTEE_SIZE]Hash32

	// Hash each pubkey with padding
	for i := range sc.Pubkeys {
		hasher.Reset()
		hasher.Write(sc.Pubkeys[i][:])
		hasher.Write(padding[:])
		hasher.Sum(hashes[i][:0])
	}

	// Merkleize the pubkey hashes
	length := params.SYNC_COMMITTEE_SIZE
	for length > 1 {
		for i := 0; i < length/2; i++ {
			hasher.Reset()
			hasher.Write(hashes[i*2][:])
			hasher.Write(hashes[i*2+1][:])
			hasher.Sum(hashes[i][:0])
		}
		length /= 2
	}

	// Hash aggregate pubkey
	var aggHash Hash32
	hasher.Reset()
	hasher.Write(sc.AggregatePubkey[:])
	hasher.Write(padding[:])
	hasher.Sum(aggHash[:0])

	// Combine pubkeys merkle root with aggregate pubkey
	var result Hash32
	hasher.Reset()
	hasher.Write(hashes[0][:])
	hasher.Write(aggHash[:])
	hasher.Sum(result[:0])

	return result
}

// GetParticipants returns the list of pubkeys that participated based on the bitmask
func (sc *SyncCommittee) GetParticipants(bits [params.SYNC_COMMITTEE_BITMASK_SIZE]byte) []BLSPubkey {
	var participants []BLSPubkey

	for i := 0; i < params.SYNC_COMMITTEE_SIZE; i++ {
		byteIndex := i / 8
		bitIndex := i % 8

		if bits[byteIndex]&(1<<bitIndex) != 0 {
			participants = append(participants, sc.Pubkeys[i])
		}
	}

	return participants
}

// SyncAggregate represents an aggregated signature from sync committee
// Spec: https://github.com/ethereum/consensus-specs/blob/dev/specs/altair/beacon-chain.md#syncaggregate
type SyncAggregate struct {
	SyncCommitteeBits      [params.SYNC_COMMITTEE_BITMASK_SIZE]byte
	SyncCommitteeSignature BLSSignature
}

// ParticipantCount returns the number of participants in the aggregate
func (sa *SyncAggregate) ParticipantCount() int {
	count := 0
	for _, b := range sa.SyncCommitteeBits {
		count += bits.OnesCount8(b)
	}
	return count
}

// HasSupermajority checks if at least 2/3 of the committee participated
func (sa *SyncAggregate) HasSupermajority() bool {
	return sa.ParticipantCount() >= params.SYNC_COMMITTEE_SUPERMAJORITY
}

// String returns a human-readable representation
func (sa *SyncAggregate) String() string {
	return fmt.Sprintf(
		"SyncAggregate{Participants: %d/%d, Supermajority: %v}",
		sa.ParticipantCount(),
		params.SYNC_COMMITTEE_SIZE,
		sa.HasSupermajority(),
	)
}

// SignedHeader represents a beacon header with sync committee signature
type SignedHeader struct {
	Header        BeaconBlockHeader
	Signature     SyncAggregate
	SignatureSlot Slot
}

// MerkleProof represents a Merkle proof for SSZ
type MerkleProof []Hash32

// Checkpoint represents a justified or finalized checkpoint
type Checkpoint struct {
	Epoch Epoch
	Root  Hash32
}

// String returns a human-readable representation
func (c *Checkpoint) String() string {
	return fmt.Sprintf("Checkpoint{Epoch: %d, Root: %s...}", c.Epoch, c.Root.Hex()[:10])
}
