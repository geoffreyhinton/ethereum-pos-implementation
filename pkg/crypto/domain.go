package crypto

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/geoffreyhinton/ethereum-pos-implementation/pkg/types"
)

// Domain types for BLS signature verification
const (
	DomainTypeBeaconProposer              = 0
	DomainTypeBeaconAttester              = 1
	DomainTypeRANDAO                      = 2
	DomainTypeDeposit                     = 3
	DomainTypeVoluntaryExit               = 4
	DomainTypeSelectionProof              = 5
	DomainTypeAggregateAndProof           = 6
	DomainTypeSyncCommittee               = 7
	DomainTypeSyncCommitteeSelectionProof = 8
	DomainTypeContributionAndProof        = 9
)

// ComputeDomain computes the domain for BLS signature verification
//
// The domain separates different signature types to prevent replay attacks
func ComputeDomain(
	domainType byte,
	forkVersion [4]byte,
	genesisValidatorsRoot types.Hash32,
) types.Hash32 {
	// Fork data root = hash(fork_version || genesis_validators_root)
	forkDataRoot := ComputeForkDataRoot(forkVersion, genesisValidatorsRoot)

	// Domain = domain_type || fork_data_root[0:28]
	var domain types.Hash32
	domain[0] = domainType
	copy(domain[4:], forkDataRoot[:28])

	return domain
}

// ComputeForkDataRoot computes the hash tree root of fork data
func ComputeForkDataRoot(forkVersion [4]byte, genesisValidatorsRoot types.Hash32) types.Hash32 {
	hasher := sha256.New()

	// Hash fork version (padded to 32 bytes)
	var forkVersionPadded [32]byte
	copy(forkVersionPadded[:], forkVersion[:])
	hasher.Write(forkVersionPadded[:])

	// Hash genesis validators root
	hasher.Write(genesisValidatorsRoot[:])

	var result types.Hash32
	hasher.Sum(result[:0])
	return result
}

// ComputeSigningRoot computes the message that needs to be signed
//
// signing_root = hash_tree_root(object) || domain
func ComputeSigningRoot(objectRoot types.Hash32, domain types.Hash32) types.Hash32 {
	hasher := sha256.New()
	hasher.Write(objectRoot[:])
	hasher.Write(domain[:])

	var signingRoot types.Hash32
	hasher.Sum(signingRoot[:0])
	return signingRoot
}

// ComputeSigningRootForHeader computes the signing root for a beacon header
func ComputeSigningRootForHeader(
	header types.BeaconBlockHeader,
	forkVersion [4]byte,
	genesisValidatorsRoot types.Hash32,
) types.Hash32 {
	// Compute domain for sync committee
	domain := ComputeDomain(
		DomainTypeSyncCommittee,
		forkVersion,
		genesisValidatorsRoot,
	)

	// Get header root
	headerRoot := header.HashTreeRoot()

	// Compute signing root
	return ComputeSigningRoot(headerRoot, domain)
}

// ComputeEpochAtSlot returns the epoch for a given slot
func ComputeEpochAtSlot(slot types.Slot) types.Epoch {
	return slot.Epoch()
}

// ComputeStartSlotAtEpoch returns the first slot of an epoch
func ComputeStartSlotAtEpoch(epoch types.Epoch) types.Slot {
	return epoch.StartSlot()
}

// ComputeSyncPeriodAtSlot returns the sync period for a given slot
func ComputeSyncPeriodAtSlot(slot types.Slot) types.SyncPeriod {
	return slot.SyncPeriod()
}

// IsActiveValidator checks if a validator is active at a given epoch
func IsActiveValidator(activationEpoch, exitEpoch, epoch types.Epoch) bool {
	return activationEpoch <= epoch && epoch < exitEpoch
}

// ComputeProposerIndex computes the proposer index for a slot
// This is a simplified version for learning purposes
func ComputeProposerIndex(
	state interface{}, // BeaconState
	slot types.Slot,
	seed types.Hash32,
) types.ValidatorIndex {
	// TODO: Implement RANDAO-based proposer selection
	// For now, return a placeholder
	return types.ValidatorIndex(slot % 100)
}

// Helper: Convert uint64 to bytes (little-endian)
func uint64ToBytes(n uint64) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, n)
	return b
}

// Helper: Hash a uint64 value
func hashUint64(n uint64) types.Hash32 {
	hasher := sha256.New()
	hasher.Write(uint64ToBytes(n))

	var result types.Hash32
	hasher.Sum(result[:0])
	return result
}
