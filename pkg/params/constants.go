package params

// Beacon chain constants
const (
	// Time parameters
	SLOTS_PER_EPOCH        = 32
	SECONDS_PER_SLOT       = 12
	EPOCHS_PER_SYNC_PERIOD = 256
	SLOTS_PER_SYNC_PERIOD  = SLOTS_PER_EPOCH * EPOCHS_PER_SYNC_PERIOD // 8192

	// State list lengths
	SLOTS_PER_HISTORICAL_ROOT    = 8192
	EPOCHS_PER_HISTORICAL_VECTOR = 65536
	EPOCHS_PER_SLASHINGS_VECTOR  = 8192

	// Validator constants
	MAX_VALIDATORS_PER_COMMITTEE = 2048
	TARGET_COMMITTEE_SIZE        = 128
	MAX_EFFECTIVE_BALANCE        = 32000000000 // 32 ETH in Gwei
	MIN_DEPOSIT_AMOUNT           = 1000000000  // 1 ETH in Gwei
	EFFECTIVE_BALANCE_INCREMENT  = 1000000000  // 1 ETH in Gwei

	// Sync committee
	SYNC_COMMITTEE_SIZE          = 512
	SYNC_COMMITTEE_BITMASK_SIZE  = SYNC_COMMITTEE_SIZE / 8         // 64 bytes
	SYNC_COMMITTEE_SUPERMAJORITY = (SYNC_COMMITTEE_SIZE*2 + 2) / 3 // 342

	// Crypto
	BLS_PUBKEY_SIZE    = 48
	BLS_SIGNATURE_SIZE = 96

	// State tree indices
	STATE_INDEX_GENESIS_TIME           = 32
	STATE_INDEX_GENESIS_VALIDATORS     = 33
	STATE_INDEX_FORK_VERSION           = 141
	STATE_INDEX_LATEST_HEADER          = 36
	STATE_INDEX_FINALIZED_CHECKPOINT   = 105
	STATE_INDEX_CURRENT_SYNC_COMMITTEE = 54
	STATE_INDEX_NEXT_SYNC_COMMITTEE    = 55

	// Body tree indices
	BODY_INDEX_EXECUTION_PAYLOAD = 25

	// Domain types
	DOMAIN_SYNC_COMMITTEE = 7
)

// Gwei represents an amount in Gwei (1 ETH = 1e9 Gwei)
type Gwei uint64

// Ether returns the amount in ETH
func (g Gwei) Ether() float64 {
	return float64(g) / 1e9
}

// FromEther creates Gwei from ETH amount
func FromEther(eth float64) Gwei {
	return Gwei(eth * 1e9)
}
