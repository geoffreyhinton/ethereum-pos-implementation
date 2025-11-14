package crypto

import (
	"fmt"

	"github.com/geoffreyhinton/ethereum-pos-implementation/pkg/types"
	bls "github.com/protolambda/bls12-381-util"
)

// BLSVerifier handles BLS signature verification
type BLSVerifier struct{}

// NewBLSVerifier creates a new BLS verifier
func NewBLSVerifier() *BLSVerifier {
	return &BLSVerifier{}
}

// VerifySignature verifies a single BLS signature
//
// Parameters:
//   - pubkey: The public key of the signer
//   - message: The message that was signed (32 bytes)
//   - signature: The BLS signature to verify
//
// Returns true if the signature is valid
func (v *BLSVerifier) VerifySignature(
	pubkey types.BLSPubkey,
	message types.Hash32,
	signature types.BLSSignature,
) (bool, error) {
	// Deserialize public key
	pk := new(bls.Pubkey)
	var pkBytes [48]byte
	copy(pkBytes[:], pubkey[:])
	if err := pk.Deserialize(&pkBytes); err != nil {
		return false, fmt.Errorf("failed to deserialize pubkey: %w", err)
	}

	// Deserialize signature
	sig := new(bls.Signature)
	var sigBytes [96]byte
	copy(sigBytes[:], signature[:])
	if err := sig.Deserialize(&sigBytes); err != nil {
		return false, fmt.Errorf("failed to deserialize signature: %w", err)
	}

	// Verify signature
	valid := bls.Verify(pk, message[:], sig)
	return valid, nil
}

// VerifyAggregateSignature verifies an aggregate signature from multiple signers
//
// This is used for sync committee signatures where multiple validators
// sign the same message and their signatures are aggregated
//
// Parameters:
//   - pubkeys: List of public keys of all signers
//   - message: The message that was signed (same for all)
//   - signature: The aggregated BLS signature
//
// Returns true if the aggregate signature is valid
func (v *BLSVerifier) VerifyAggregateSignature(
	pubkeys []types.BLSPubkey,
	message types.Hash32,
	signature types.BLSSignature,
) (bool, error) {
	if len(pubkeys) == 0 {
		return false, fmt.Errorf("no public keys provided")
	}

	// Deserialize all public keys
	pks := make([]*bls.Pubkey, len(pubkeys))
	for i, pkBytes := range pubkeys {
		pk := new(bls.Pubkey)
		var pkArray [48]byte
		copy(pkArray[:], pkBytes[:])
		if err := pk.Deserialize(&pkArray); err != nil {
			return false, fmt.Errorf("failed to deserialize pubkey %d: %w", i, err)
		}
		pks[i] = pk
	}

	// Deserialize signature
	sig := new(bls.Signature)
	var sigBytes [96]byte
	copy(sigBytes[:], signature[:])
	if err := sig.Deserialize(&sigBytes); err != nil {
		return false, fmt.Errorf("failed to deserialize signature: %w", err)
	}

	// Fast aggregate verify: verifies that all pubkeys signed the same message
	// and the aggregate signature is correct
	valid := bls.FastAggregateVerify(pks, message[:], sig)
	return valid, nil
}

// VerifySyncCommitteeSignature verifies a sync committee aggregate signature
//
// This is a helper function that:
// 1. Extracts participant pubkeys based on the bitmask
// 2. Computes the signing root
// 3. Verifies the aggregate signature
func (v *BLSVerifier) VerifySyncCommitteeSignature(
	syncCommittee *types.SyncCommittee,
	syncAggregate types.SyncAggregate,
	header types.BeaconBlockHeader,
	forkVersion [4]byte,
	genesisValidatorsRoot types.Hash32,
) (bool, error) {
	// Get participants from bitmask
	participants := syncCommittee.GetParticipants(syncAggregate.SyncCommitteeBits)

	if len(participants) == 0 {
		return false, fmt.Errorf("no participants in sync aggregate")
	}

	// Compute signing root
	signingRoot := ComputeSigningRootForHeader(
		header,
		forkVersion,
		genesisValidatorsRoot,
	)

	// Verify aggregate signature
	return v.VerifyAggregateSignature(
		participants,
		signingRoot,
		syncAggregate.SyncCommitteeSignature,
	)
}

// AggregatePublicKeys aggregates multiple public keys into one
// This is used to create the aggregate pubkey for a sync committee
func AggregatePublicKeys(pubkeys []types.BLSPubkey) (types.BLSPubkey, error) {
	if len(pubkeys) == 0 {
		return types.BLSPubkey{}, fmt.Errorf("no public keys to aggregate")
	}

	// Deserialize all pubkeys
	pks := make([]*bls.Pubkey, len(pubkeys))
	for i, pkBytes := range pubkeys {
		pk := new(bls.Pubkey)
		var pkArray [48]byte
		copy(pkArray[:], pkBytes[:])
		if err := pk.Deserialize(&pkArray); err != nil {
			return types.BLSPubkey{}, fmt.Errorf("failed to deserialize pubkey %d: %w", i, err)
		}
		pks[i] = pk
	}

	// Aggregate all pubkeys
	aggPk, err := bls.AggregatePubkeys(pks)
	if err != nil {
		return types.BLSPubkey{}, fmt.Errorf("failed to aggregate pubkeys: %w", err)
	}

	// Serialize result
	var result types.BLSPubkey
	serialized := aggPk.Serialize()
	copy(result[:], serialized[:])

	return result, nil
}

// DummyVerifier is a verifier that always returns true (for testing)
type DummyVerifier struct{}

func (v *DummyVerifier) VerifySignature(
	pubkey types.BLSPubkey,
	message types.Hash32,
	signature types.BLSSignature,
) (bool, error) {
	return true, nil
}

func (v *DummyVerifier) VerifyAggregateSignature(
	pubkeys []types.BLSPubkey,
	message types.Hash32,
	signature types.BLSSignature,
) (bool, error) {
	return true, nil
}

func (v *DummyVerifier) VerifySyncCommitteeSignature(
	syncCommittee *types.SyncCommittee,
	syncAggregate types.SyncAggregate,
	header types.BeaconBlockHeader,
	forkVersion [4]byte,
	genesisValidatorsRoot types.Hash32,
) (bool, error) {
	return true, nil
}
