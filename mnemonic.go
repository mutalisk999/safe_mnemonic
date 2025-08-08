package safe_mnemonic

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/big"
	"strings"
	"time"
)

func generateSecrets(strength int) []byte {
	tsStart := time.Now().UnixNano()
	hashBytes := make([]byte, strength/8)
	_, _ = rand.Read(hashBytes)
	for {
		tsNow := time.Now().UnixNano()
		hashBytes = binary.BigEndian.AppendUint64(hashBytes, uint64(tsNow))

		bs := sha256.Sum256(hashBytes)
		hashBytes = bs[:]

		if (tsNow - tsStart) > time.Second.Nanoseconds()/10 {
			return hashBytes[0 : strength/8]
		}
	}
}

func Generate(args ...int) (string, error) {
	strength := 128
	if len(args) == 1 {
		strength = args[0]
	}
	if !(strength == 128 || strength == 160 || strength == 192 || strength == 224 || strength == 256) {
		return "", fmt.Errorf("invalid strength value. Allowed values are [128, 160, 192, 224, 256]")
	}

	secretsBytes := generateSecrets(strength)
	checkBytes := sha256.Sum256(secretsBytes)
	bitsCnt := strength / 32
	bitsVal := int64(checkBytes[0]) >> (8 - bitsCnt)

	mnemonicList := make([]string, 0)
	secretsInt := big.NewInt(0).SetBytes(secretsBytes)
	secretsInt = secretsInt.Lsh(secretsInt, uint(bitsCnt))
	secretsInt = secretsInt.Add(secretsInt, big.NewInt(bitsVal))
	remainder := big.NewInt(0)

	repeatableSet := make(map[string]bool)
	for {
		if secretsInt.Cmp(big.NewInt(0)) == 0 {
			break
		}
		secretsInt, remainder = secretsInt.DivMod(secretsInt, big.NewInt(2048), remainder)
		mnemonic := WORDLIST[remainder.Int64()]

		_, repeat := repeatableSet[mnemonic]
		if repeat {
			return Generate(args...)
		} else {
			repeatableSet[mnemonic] = true
			mnemonicList = append(mnemonicList, mnemonic)
		}
	}

	for i, j := 0, len(mnemonicList)-1; i < j; i, j = i+1, j-1 {
		mnemonicList[i], mnemonicList[j] = mnemonicList[j], mnemonicList[i]
	}

	return strings.Join(mnemonicList, " "), nil
}
