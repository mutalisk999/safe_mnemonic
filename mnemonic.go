// Package safe_mnemonic generates BIP39 mnemonic sentences from entropy read
// from the operating system's cryptographically secure random number generator.
package safe_mnemonic

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"math/big"
	"strings"
)

// validStrength reports whether strength is a BIP39-allowed entropy size in bits.
func validStrength(strength int) bool {
	switch strength {
	case 128, 160, 192, 224, 256:
		return true
	default:
		return false
	}
}

// generateSecrets returns strength/8 bytes read from the operating system's
// cryptographically secure random number generator.
func generateSecrets(strength int) ([]byte, error) {
	secrets := make([]byte, strength/8)
	if _, err := io.ReadFull(rand.Reader, secrets); err != nil {
		return nil, fmt.Errorf("read random bytes: %w", err)
	}
	return secrets, nil
}

// encodeSecrets converts entropy bytes into a BIP39 mnemonic sentence.
// The entropy length must correspond to an allowed BIP39 strength
// (16, 20, 24, 28 or 32 bytes).
func encodeSecrets(secretsBytes []byte) (string, error) {
	strength := len(secretsBytes) * 8
	if !validStrength(strength) {
		return "", fmt.Errorf("invalid entropy length %d bytes: strength must be one of [128, 160, 192, 224, 256] bits", len(secretsBytes))
	}

	checkBytes := sha256.Sum256(secretsBytes)
	bitsCnt := strength / 32
	bitsVal := int64(checkBytes[0]) >> (8 - bitsCnt)

	secretsInt := big.NewInt(0).SetBytes(secretsBytes)
	secretsInt.Lsh(secretsInt, uint(bitsCnt))
	secretsInt.Add(secretsInt, big.NewInt(bitsVal))

	totalBits := strength + bitsCnt
	wordCount := totalBits / 11
	mnemonicList := make([]string, wordCount)

	base := big.NewInt(2048)
	remainder := big.NewInt(0)
	for i := wordCount - 1; i >= 0; i-- {
		secretsInt, remainder = secretsInt.DivMod(secretsInt, base, remainder)
		mnemonicList[i] = wordlist[remainder.Int64()]
	}

	return strings.Join(mnemonicList, " "), nil
}

// Generate creates a BIP39 mnemonic with the given strength in bits.
// Allowed strengths are 128, 160, 192, 224 and 256; the default is 128.
func Generate(args ...int) (string, error) {
	strength := 128
	if len(args) == 1 {
		strength = args[0]
	} else if len(args) > 1 {
		return "", fmt.Errorf("too many arguments")
	}
	if !validStrength(strength) {
		return "", fmt.Errorf("invalid strength value. Allowed values are [128, 160, 192, 224, 256]")
	}

	secretsBytes, err := generateSecrets(strength)
	if err != nil {
		return "", err
	}

	return encodeSecrets(secretsBytes)
}
