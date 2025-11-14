package crypto

import (
	"crypto/rand"
	"testing"

	"github.com/geoffreyhinton/ethereum-pos-implementation/pkg/params"
	"github.com/geoffreyhinton/ethereum-pos-implementation/pkg/types"
	bls "github.com/protolambda/bls12-381-util"
)

// Helper function to generate a random secret key for testing
func generateRandomSecretKey(t *testing.T) *bls.SecretKey {
	t.Helper()
	var skBytes [32]byte
	if _, err := rand.Read(skBytes[:]); err != nil {
		t.Fatalf("failed to generate random bytes: %v", err)
	}
	sk := new(bls.SecretKey)
	if err := sk.Deserialize(&skBytes); err != nil {
		t.Fatalf("failed to deserialize secret key: %v", err)
	}
	return sk
}

// TestVerifySignature tests single BLS signature verification
func TestVerifySignature(t *testing.T) {
	verifier := NewBLSVerifier()

	// Generate a test keypair
	sk := generateRandomSecretKey(t)
	pk, err := bls.SkToPk(sk)
	if err != nil {
		t.Fatalf("failed to get pubkey: %v", err)
	}

	// Create message to sign
	message := types.Hash32{1, 2, 3, 4, 5}

	// Sign the message
	sig := bls.Sign(sk, message[:])

	// Convert to types
	var pubkey types.BLSPubkey
	var signature types.BLSSignature
	pkSerialized := pk.Serialize()
	copy(pubkey[:], pkSerialized[:])
	sigSerialized := sig.Serialize()
	copy(signature[:], sigSerialized[:])

	// Test valid signature
	t.Run("valid signature", func(t *testing.T) {
		valid, err := verifier.VerifySignature(pubkey, message, signature)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !valid {
			t.Error("expected signature to be valid")
		}
	})

	// Test invalid signature (wrong message)
	t.Run("invalid signature - wrong message", func(t *testing.T) {
		wrongMessage := types.Hash32{9, 8, 7, 6, 5}
		valid, err := verifier.VerifySignature(pubkey, wrongMessage, signature)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if valid {
			t.Error("expected signature to be invalid for wrong message")
		}
	})

	// Test invalid signature (wrong pubkey)
	t.Run("invalid signature - wrong pubkey", func(t *testing.T) {
		sk2 := generateRandomSecretKey(t)
		pk2, err := bls.SkToPk(sk2)
		if err != nil {
			t.Fatalf("failed to get pubkey: %v", err)
		}
		var wrongPubkey types.BLSPubkey
		pk2Serialized := pk2.Serialize()
		copy(wrongPubkey[:], pk2Serialized[:])

		valid, err := verifier.VerifySignature(wrongPubkey, message, signature)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if valid {
			t.Error("expected signature to be invalid for wrong pubkey")
		}
	})

	// Test invalid pubkey bytes
	t.Run("invalid pubkey bytes", func(t *testing.T) {
		invalidPubkey := types.BLSPubkey{0xFF, 0xFF, 0xFF}
		_, err := verifier.VerifySignature(invalidPubkey, message, signature)
		if err == nil {
			t.Error("expected error for invalid pubkey bytes")
		}
	})

	// Test invalid signature bytes
	t.Run("invalid signature bytes", func(t *testing.T) {
		invalidSignature := types.BLSSignature{0xFF, 0xFF, 0xFF}
		_, err := verifier.VerifySignature(pubkey, message, invalidSignature)
		if err == nil {
			t.Error("expected error for invalid signature bytes")
		}
	})
}

// TestVerifyAggregateSignature tests aggregate BLS signature verification
func TestVerifyAggregateSignature(t *testing.T) {
	verifier := NewBLSVerifier()
	message := types.Hash32{1, 2, 3, 4, 5}

	// Generate multiple keypairs
	numKeys := 3
	sks := make([]*bls.SecretKey, numKeys)
	pubkeys := make([]types.BLSPubkey, numKeys)

	for i := 0; i < numKeys; i++ {
		sks[i] = generateRandomSecretKey(t)
		pk, err := bls.SkToPk(sks[i])
		if err != nil {
			t.Fatalf("failed to get pubkey %d: %v", i, err)
		}
		pkSerialized := pk.Serialize()
		copy(pubkeys[i][:], pkSerialized[:])
	}

	// Create signatures from each key
	sigs := make([]*bls.Signature, numKeys)
	for i := 0; i < numKeys; i++ {
		sigs[i] = bls.Sign(sks[i], message[:])
	}

	// Aggregate signatures
	aggSig, err := bls.Aggregate(sigs)
	if err != nil {
		t.Fatalf("failed to aggregate signatures: %v", err)
	}

	var aggregateSignature types.BLSSignature
	aggSigSerialized := aggSig.Serialize()
	copy(aggregateSignature[:], aggSigSerialized[:])

	// Test valid aggregate signature
	t.Run("valid aggregate signature", func(t *testing.T) {
		valid, err := verifier.VerifyAggregateSignature(pubkeys, message, aggregateSignature)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !valid {
			t.Error("expected aggregate signature to be valid")
		}
	})

	// Test empty pubkeys
	t.Run("empty pubkeys", func(t *testing.T) {
		_, err := verifier.VerifyAggregateSignature([]types.BLSPubkey{}, message, aggregateSignature)
		if err == nil {
			t.Error("expected error for empty pubkeys")
		}
	})

	// Test invalid aggregate signature (wrong message)
	t.Run("invalid aggregate - wrong message", func(t *testing.T) {
		wrongMessage := types.Hash32{9, 8, 7, 6, 5}
		valid, err := verifier.VerifyAggregateSignature(pubkeys, wrongMessage, aggregateSignature)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if valid {
			t.Error("expected aggregate signature to be invalid for wrong message")
		}
	})

	// Test invalid aggregate signature (missing pubkey)
	t.Run("invalid aggregate - missing pubkey", func(t *testing.T) {
		incompletePubkeys := pubkeys[:numKeys-1]
		valid, err := verifier.VerifyAggregateSignature(incompletePubkeys, message, aggregateSignature)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if valid {
			t.Error("expected aggregate signature to be invalid with missing pubkey")
		}
	})

	// Test single signer aggregate
	t.Run("single signer aggregate", func(t *testing.T) {
		singleSig := bls.Sign(sks[0], message[:])
		var singleAggSig types.BLSSignature
		singleSigSerialized := singleSig.Serialize()
		copy(singleAggSig[:], singleSigSerialized[:])

		valid, err := verifier.VerifyAggregateSignature(pubkeys[:1], message, singleAggSig)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !valid {
			t.Error("expected single signer aggregate to be valid")
		}
	})
}

// TestAggregatePublicKeys tests public key aggregation
func TestAggregatePublicKeys(t *testing.T) {
	// Generate multiple keypairs
	numKeys := 3
	pubkeys := make([]types.BLSPubkey, numKeys)

	for i := 0; i < numKeys; i++ {
		sk := generateRandomSecretKey(t)
		pk, err := bls.SkToPk(sk)
		if err != nil {
			t.Fatalf("failed to get pubkey %d: %v", i, err)
		}
		pkSerialized := pk.Serialize()
		copy(pubkeys[i][:], pkSerialized[:])
	}

	// Test aggregation
	t.Run("aggregate multiple keys", func(t *testing.T) {
		aggPubkey, err := AggregatePublicKeys(pubkeys)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		// Verify result is not zero
		if aggPubkey == (types.BLSPubkey{}) {
			t.Error("aggregate pubkey should not be zero")
		}

		// Verify result has valid BLS pubkey format (48 bytes)
		if len(aggPubkey) != params.BLS_PUBKEY_SIZE {
			t.Errorf("expected pubkey size %d, got %d", params.BLS_PUBKEY_SIZE, len(aggPubkey))
		}
	})

	// Test single key aggregation
	t.Run("aggregate single key", func(t *testing.T) {
		aggPubkey, err := AggregatePublicKeys(pubkeys[:1])
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		// Should be equal to the original key
		if aggPubkey != pubkeys[0] {
			t.Error("aggregate of single key should equal original key")
		}
	})

	// Test empty input
	t.Run("empty input", func(t *testing.T) {
		_, err := AggregatePublicKeys([]types.BLSPubkey{})
		if err == nil {
			t.Error("expected error for empty pubkey list")
		}
	})

	// Test invalid pubkey
	t.Run("invalid pubkey", func(t *testing.T) {
		invalidPubkeys := []types.BLSPubkey{
			{0xFF, 0xFF, 0xFF},
		}
		_, err := AggregatePublicKeys(invalidPubkeys)
		if err == nil {
			t.Error("expected error for invalid pubkey")
		}
	})
}

// TestVerifySyncCommitteeSignature tests sync committee signature verification
func TestVerifySyncCommitteeSignature(t *testing.T) {
	verifier := NewBLSVerifier()

	// Create a test sync committee with 512 validators
	var syncCommittee types.SyncCommittee
	numParticipants := 10
	sks := make([]*bls.SecretKey, numParticipants)

	// Generate keys for participants
	for i := 0; i < numParticipants; i++ {
		sks[i] = generateRandomSecretKey(t)
		pk, err := bls.SkToPk(sks[i])
		if err != nil {
			t.Fatalf("failed to get pubkey %d: %v", i, err)
		}
		pkSerialized := pk.Serialize()
		copy(syncCommittee.Pubkeys[i][:], pkSerialized[:])
	}

	// Fill remaining slots with random keys (non-participants)
	for i := numParticipants; i < params.SYNC_COMMITTEE_SIZE; i++ {
		sk := generateRandomSecretKey(t)
		pk, err := bls.SkToPk(sk)
		if err != nil {
			t.Fatalf("failed to get pubkey %d: %v", i, err)
		}
		pkSerialized := pk.Serialize()
		copy(syncCommittee.Pubkeys[i][:], pkSerialized[:])
	}

	// Create test header
	header := types.BeaconBlockHeader{
		Slot:          types.Slot(100),
		ProposerIndex: types.ValidatorIndex(1),
		ParentRoot:    types.Hash32{1, 2, 3},
		StateRoot:     types.Hash32{4, 5, 6},
		BodyRoot:      types.Hash32{7, 8, 9},
	}

	forkVersion := [4]byte{0x01, 0x02, 0x03, 0x04}
	genesisValidatorsRoot := types.Hash32{10, 11, 12}

	// Compute signing root
	signingRoot := ComputeSigningRootForHeader(header, forkVersion, genesisValidatorsRoot)

	// Create signatures from participants
	sigs := make([]*bls.Signature, numParticipants)
	for i := 0; i < numParticipants; i++ {
		sigs[i] = bls.Sign(sks[i], signingRoot[:])
	}

	// Aggregate signatures
	aggSig, err := bls.Aggregate(sigs)
	if err != nil {
		t.Fatalf("failed to aggregate signatures: %v", err)
	}

	// Create sync aggregate with bitmask for first numParticipants
	var syncAggregate types.SyncAggregate
	for i := 0; i < numParticipants; i++ {
		byteIndex := i / 8
		bitIndex := i % 8
		syncAggregate.SyncCommitteeBits[byteIndex] |= (1 << bitIndex)
	}
	aggSigSerialized := aggSig.Serialize()
	copy(syncAggregate.SyncCommitteeSignature[:], aggSigSerialized[:])

	// Test valid sync committee signature
	t.Run("valid sync committee signature", func(t *testing.T) {
		valid, err := verifier.VerifySyncCommitteeSignature(
			&syncCommittee,
			syncAggregate,
			header,
			forkVersion,
			genesisValidatorsRoot,
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !valid {
			t.Error("expected sync committee signature to be valid")
		}
	})

	// Test no participants
	t.Run("no participants", func(t *testing.T) {
		emptyAggregate := types.SyncAggregate{}
		_, err := verifier.VerifySyncCommitteeSignature(
			&syncCommittee,
			emptyAggregate,
			header,
			forkVersion,
			genesisValidatorsRoot,
		)
		if err == nil {
			t.Error("expected error for no participants")
		}
	})
}

// TestDummyVerifier tests the dummy verifier for testing purposes
func TestDummyVerifier(t *testing.T) {
	verifier := &DummyVerifier{}

	t.Run("dummy verify signature", func(t *testing.T) {
		valid, err := verifier.VerifySignature(
			types.BLSPubkey{},
			types.Hash32{},
			types.BLSSignature{},
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !valid {
			t.Error("dummy verifier should always return true")
		}
	})

	t.Run("dummy verify aggregate", func(t *testing.T) {
		valid, err := verifier.VerifyAggregateSignature(
			[]types.BLSPubkey{},
			types.Hash32{},
			types.BLSSignature{},
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !valid {
			t.Error("dummy verifier should always return true")
		}
	})

	t.Run("dummy verify sync committee", func(t *testing.T) {
		valid, err := verifier.VerifySyncCommitteeSignature(
			&types.SyncCommittee{},
			types.SyncAggregate{},
			types.BeaconBlockHeader{},
			[4]byte{},
			types.Hash32{},
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !valid {
			t.Error("dummy verifier should always return true")
		}
	})
}

// BenchmarkVerifySignature benchmarks single signature verification
func BenchmarkVerifySignature(b *testing.B) {
	verifier := NewBLSVerifier()
	
	// Create helper that doesn't call b.Fatalf (not allowed in benchmarks)
	var skBytes [32]byte
	rand.Read(skBytes[:])
	sk := new(bls.SecretKey)
	sk.Deserialize(&skBytes)
	
	pk, _ := bls.SkToPk(sk)
	message := types.Hash32{1, 2, 3, 4, 5}
	sig := bls.Sign(sk, message[:])

	var pubkey types.BLSPubkey
	var signature types.BLSSignature
	pkSerialized := pk.Serialize()
	copy(pubkey[:], pkSerialized[:])
	sigSerialized := sig.Serialize()
	copy(signature[:], sigSerialized[:])

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		verifier.VerifySignature(pubkey, message, signature)
	}
}

// BenchmarkVerifyAggregateSignature benchmarks aggregate signature verification
func BenchmarkVerifyAggregateSignature(b *testing.B) {
	verifier := NewBLSVerifier()
	message := types.Hash32{1, 2, 3, 4, 5}
	numKeys := 100

	sks := make([]*bls.SecretKey, numKeys)
	pubkeys := make([]types.BLSPubkey, numKeys)
	sigs := make([]*bls.Signature, numKeys)

	for i := 0; i < numKeys; i++ {
		var skBytes [32]byte
		rand.Read(skBytes[:])
		sks[i] = new(bls.SecretKey)
		sks[i].Deserialize(&skBytes)
		
		pk, _ := bls.SkToPk(sks[i])
		pkSerialized := pk.Serialize()
		copy(pubkeys[i][:], pkSerialized[:])
		sigs[i] = bls.Sign(sks[i], message[:])
	}

	aggSig, _ := bls.Aggregate(sigs)

	var aggregateSignature types.BLSSignature
	aggSigSerialized := aggSig.Serialize()
	copy(aggregateSignature[:], aggSigSerialized[:])

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		verifier.VerifyAggregateSignature(pubkeys, message, aggregateSignature)
	}
}

// BenchmarkAggregatePublicKeys benchmarks public key aggregation
func BenchmarkAggregatePublicKeys(b *testing.B) {
	numKeys := 512
	pubkeys := make([]types.BLSPubkey, numKeys)

	for i := 0; i < numKeys; i++ {
		var skBytes [32]byte
		rand.Read(skBytes[:])
		sk := new(bls.SecretKey)
		sk.Deserialize(&skBytes)
		
		pk, _ := bls.SkToPk(sk)
		pkSerialized := pk.Serialize()
		copy(pubkeys[i][:], pkSerialized[:])
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		AggregatePublicKeys(pubkeys)
	}
}
