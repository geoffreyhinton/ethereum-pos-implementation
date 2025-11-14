package types

import (
	"encoding/binary"
	"fmt"

	"github.com/geoffreyhinton/ethereum-pos-implementation/pkg/params"
)

// Slot represents a time slot in the beacon chain (12 seconds)
type Slot uint64

// Epoch represents an epoch (32 slots = 6.4 minutes)
type Epoch uint64

// ValidatorIndex represents a validator's index in the registry
type ValidatorIndex uint64

// SyncPeriod represents a sync committee period (8192 slots ≈ 27 hours)
type SyncPeriod uint64

// Hash32 represents a 32-byte hash
type Hash32 [32]byte

// BLSPubkey represents a BLS12-381 public key (48 bytes)
type BLSPubkey [params.BLS_PUBKEY_SIZE]byte

// BLSSignature represents a BLS12-381 signature (96 bytes)
type BLSSignature [params.BLS_SIGNATURE_SIZE]byte

// Slot conversions
func (s Slot) Epoch() Epoch {
	return Epoch(s / params.SLOTS_PER_EPOCH)
}

func (s Slot) SyncPeriod() SyncPeriod {
	return SyncPeriod(s / params.SLOTS_PER_SYNC_PERIOD)
}

func (s Slot) String() string {
	return fmt.Sprintf("Slot(%d)", s)
}

// Epoch conversions
func (e Epoch) StartSlot() Slot {
	return Slot(e * params.SLOTS_PER_EPOCH)
}

func (e Epoch) EndSlot() Slot {
	return Slot((e+1)*params.SLOTS_PER_EPOCH - 1)
}

func (e Epoch) SyncPeriod() SyncPeriod {
	return SyncPeriod(e / params.EPOCHS_PER_SYNC_PERIOD)
}

func (e Epoch) String() string {
	return fmt.Sprintf("Epoch(%d)", e)
}

// SyncPeriod conversions
func (p SyncPeriod) StartEpoch() Epoch {
	return Epoch(p * params.EPOCHS_PER_SYNC_PERIOD)
}

func (p SyncPeriod) StartSlot() Slot {
	return Slot(p * params.SLOTS_PER_SYNC_PERIOD)
}

func (p SyncPeriod) String() string {
	return fmt.Sprintf("Period(%d)", p)
}

// Hash32 utilities
func (h Hash32) Hex() string {
	return fmt.Sprintf("0x%x", h[:])
}

func (h Hash32) IsZero() bool {
	for _, b := range h {
		if b != 0 {
			return false
		}
	}
	return true
}

// BLSPubkey utilities
func (p BLSPubkey) Hex() string {
	return fmt.Sprintf("0x%x", p[:])
}

// BLSSignature utilities
func (s BLSSignature) Hex() string {
	return fmt.Sprintf("0x%x", s[:])
}

// Uint64ToBytes converts uint64 to little-endian bytes
func Uint64ToBytes(n uint64) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, n)
	return b
}

// BytesToUint64 converts little-endian bytes to uint64
func BytesToUint64(b []byte) uint64 {
	return binary.LittleEndian.Uint64(b)
}
