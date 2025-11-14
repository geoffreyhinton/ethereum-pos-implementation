package params

import "encoding/hex"

// ChainConfig contains configuration for a specific Ethereum network
type ChainConfig struct {
	Name                  string
	GenesisTime           uint64
	GenesisValidatorsRoot [32]byte

	// Fork versions
	GenesisForkVersion   [4]byte
	AltairForkVersion    [4]byte
	BellatrixForkVersion [4]byte
	CapellaForkVersion   [4]byte
	DenebForkVersion     [4]byte

	// Fork epochs
	AltairForkEpoch    uint64
	BellatrixForkEpoch uint64
	CapellaForkEpoch   uint64
	DenebForkEpoch     uint64
}

// GetForkVersion returns the fork version for a given epoch
func (c *ChainConfig) GetForkVersion(epoch uint64) [4]byte {
	if epoch >= c.DenebForkEpoch {
		return c.DenebForkVersion
	}
	if epoch >= c.CapellaForkEpoch {
		return c.CapellaForkVersion
	}
	if epoch >= c.BellatrixForkEpoch {
		return c.BellatrixForkVersion
	}
	if epoch >= c.AltairForkEpoch {
		return c.AltairForkVersion
	}
	return c.GenesisForkVersion
}

// MainnetConfig is the configuration for Ethereum mainnet
var MainnetConfig = &ChainConfig{
	Name:                  "mainnet",
	GenesisTime:           1606824023,
	GenesisValidatorsRoot: mustDecodeHex("4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95"),

	GenesisForkVersion:   [4]byte{0x00, 0x00, 0x00, 0x00},
	AltairForkVersion:    [4]byte{0x01, 0x00, 0x00, 0x00},
	BellatrixForkVersion: [4]byte{0x02, 0x00, 0x00, 0x00},
	CapellaForkVersion:   [4]byte{0x03, 0x00, 0x00, 0x00},
	DenebForkVersion:     [4]byte{0x04, 0x00, 0x00, 0x00},

	AltairForkEpoch:    74240,
	BellatrixForkEpoch: 144896,
	CapellaForkEpoch:   194048,
	DenebForkEpoch:     269568,
}

// SepoliaConfig is the configuration for Sepolia testnet
var SepoliaConfig = &ChainConfig{
	Name:                  "sepolia",
	GenesisTime:           1655733600,
	GenesisValidatorsRoot: mustDecodeHex("d8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078"),

	GenesisForkVersion:   [4]byte{0x90, 0x00, 0x00, 0x69},
	AltairForkVersion:    [4]byte{0x90, 0x00, 0x00, 0x70},
	BellatrixForkVersion: [4]byte{0x90, 0x00, 0x00, 0x71},
	CapellaForkVersion:   [4]byte{0x90, 0x00, 0x00, 0x72},
	DenebForkVersion:     [4]byte{0x90, 0x00, 0x00, 0x73},

	AltairForkEpoch:    50,
	BellatrixForkEpoch: 100,
	CapellaForkEpoch:   56832,
	DenebForkEpoch:     132608,
}

// HoleskyConfig is the configuration for Holesky testnet
var HoleskyConfig = &ChainConfig{
	Name:                  "holesky",
	GenesisTime:           1695902400,
	GenesisValidatorsRoot: mustDecodeHex("9143aa7c615a7f7115e2b6aac319c03529df8242ae705fba9df39b79c59fa8b1"),

	GenesisForkVersion:   [4]byte{0x01, 0x01, 0x70, 0x00},
	AltairForkVersion:    [4]byte{0x02, 0x01, 0x70, 0x00},
	BellatrixForkVersion: [4]byte{0x03, 0x01, 0x70, 0x00},
	CapellaForkVersion:   [4]byte{0x04, 0x01, 0x70, 0x00},
	DenebForkVersion:     [4]byte{0x05, 0x01, 0x70, 0x00},

	AltairForkEpoch:    0,
	BellatrixForkEpoch: 0,
	CapellaForkEpoch:   256,
	DenebForkEpoch:     29696,
}

func mustDecodeHex(s string) [32]byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	var result [32]byte
	copy(result[:], b)
	return result
}
