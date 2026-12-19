package safe_mnemonic

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"
)

var wordIndex = func() map[string]int {
	m := make(map[string]int, len(wordlist))
	for i, w := range wordlist {
		m[w] = i
	}
	return m
}()

// validateMnemonic checks BIP39 word count, wordlist membership and checksum.
func validateMnemonic(t *testing.T, mnemonic string) {
	t.Helper()
	words := strings.Fields(mnemonic)
	totalBits := len(words) * 11
	if totalBits%33 != 0 {
		t.Fatalf("invalid word count %d", len(words))
	}
	entropyBits := totalBits / 33 * 32

	value := big.NewInt(0)
	base := big.NewInt(2048)
	for _, w := range words {
		idx, ok := wordIndex[w]
		if !ok {
			t.Fatalf("word %q is not in the BIP39 wordlist", w)
		}
		value.Mul(value, base)
		value.Add(value, big.NewInt(int64(idx)))
	}

	checksumBits := totalBits - entropyBits
	checksum := new(big.Int).And(value, new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(checksumBits)), big.NewInt(1)))
	entropy := new(big.Int).Rsh(value, uint(checksumBits))

	entropyBytes := make([]byte, entropyBits/8)
	entropy.FillBytes(entropyBytes)

	hash := sha256.Sum256(entropyBytes)
	expected := int64(hash[0]) >> (8 - (entropyBits / 32))
	if checksum.Int64() != expected {
		t.Fatalf("bad checksum: got %d, want %d", checksum.Int64(), expected)
	}
}

func TestGenerateStrength(t *testing.T) {
	cases := []struct {
		strength int
		words    int
	}{
		{128, 12},
		{160, 15},
		{192, 18},
		{224, 21},
		{256, 24},
	}

	for _, tc := range cases {
		mnemonic, err := Generate(tc.strength)
		if err != nil {
			t.Fatalf("Generate(%d) failed: %v", tc.strength, err)
		}
		if got := len(strings.Fields(mnemonic)); got != tc.words {
			t.Fatalf("Generate(%d): got %d words, want %d", tc.strength, got, tc.words)
		}
		validateMnemonic(t, mnemonic)
	}
}

func TestGenerateDefaultAndRepeatedCalls(t *testing.T) {
	for i := 0; i < 20; i++ {
		mnemonic, err := Generate()
		if err != nil {
			t.Fatal(err)
		}
		if got := len(strings.Fields(mnemonic)); got != 12 {
			t.Fatalf("default Generate: got %d words, want 12", got)
		}
		validateMnemonic(t, mnemonic)
	}
}

func TestGenerateInvalidStrength(t *testing.T) {
	for _, strength := range []int{-1, 0, 64, 129, 512} {
		if _, err := Generate(strength); err == nil {
			t.Fatalf("Generate(%d) should have failed", strength)
		}
	}
	if _, err := Generate(128, 256); err == nil {
		t.Fatal("Generate with multiple arguments should have failed")
	}
}

type failingReader struct {
	err error
}

func (r failingReader) Read([]byte) (int, error) {
	return 0, r.err
}

func TestGenerateRandomSourceFailure(t *testing.T) {
	orig := rand.Reader
	entropyErr := errors.New("entropy source unavailable")
	rand.Reader = failingReader{err: entropyErr}
	defer func() { rand.Reader = orig }()

	mnemonic, err := Generate()
	if err == nil {
		t.Fatal("Generate should fail when the random source fails")
	}
	if !errors.Is(err, entropyErr) {
		t.Fatalf("error should wrap the random source error, got: %v", err)
	}
	if mnemonic != "" {
		t.Fatalf("Generate returned a mnemonic on error: %q", mnemonic)
	}
}

// TestWordlistIntegrity verifies the wordlist matches the official BIP39 English list.
func TestWordlistIntegrity(t *testing.T) {
	if len(wordlist) != 2048 {
		t.Fatalf("wordlist has %d words, want 2048", len(wordlist))
	}

	hash := sha256.New()
	for i, w := range wordlist {
		if w == "" {
			t.Fatalf("empty word at index %d", i)
		}
		if i > 0 && wordlist[i-1] >= w {
			t.Fatalf("wordlist not sorted/unique at index %d: %q >= %q", i, wordlist[i-1], w)
		}
		hash.Write([]byte(w))
		hash.Write([]byte{'\n'})
	}

	const wantHash = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
	if got := hex.EncodeToString(hash.Sum(nil)); got != wantHash {
		t.Fatalf("wordlist hash mismatch: got %s, want %s", got, wantHash)
	}
}

// TestEncodeOfficialVectors checks against the BIP39 reference test vectors.
func TestEncodeOfficialVectors(t *testing.T) {
	cases := []struct {
		name    string
		entropy []byte
		want    string
	}{
		{
			name:    "128-bit zeros",
			entropy: make([]byte, 16),
			want:    strings.Repeat("abandon ", 11) + "about",
		},
		{
			name:    "256-bit zeros",
			entropy: make([]byte, 32),
			want:    strings.Repeat("abandon ", 23) + "art",
		},
		{
			name:    "128-bit 7f",
			entropy: bytes.Repeat([]byte{0x7f}, 16),
			want:    "legal winner thank year wave sausage worth useful legal winner thank yellow",
		},
		{
			name:    "128-bit 80",
			entropy: bytes.Repeat([]byte{0x80}, 16),
			want:    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
		},
		{
			name:    "128-bit ff",
			entropy: bytes.Repeat([]byte{0xff}, 16),
			want:    strings.Repeat("zoo ", 11) + "wrong",
		},
	}

	for _, tc := range cases {
		got, err := encodeSecrets(tc.entropy)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got != tc.want {
			t.Fatalf("%s:\n got: %s\nwant: %s", tc.name, got, tc.want)
		}
	}
}

// TestEncodeLeadingZeroWord guards against dropping leading "abandon" words.
func TestEncodeLeadingZeroWord(t *testing.T) {
	entropy := make([]byte, 16)
	entropy[15] = 1 // top 11 bits are zero, first word index is 0

	mnemonic, err := encodeSecrets(entropy)
	if err != nil {
		t.Fatal(err)
	}
	words := strings.Fields(mnemonic)
	if len(words) != 12 {
		t.Fatalf("got %d words, want 12", len(words))
	}
	if words[0] != "abandon" {
		t.Fatalf("first word = %q, want abandon", words[0])
	}
	validateMnemonic(t, mnemonic)
}

func TestEncodeInvalidEntropyLength(t *testing.T) {
	for _, n := range []int{0, 1, 15, 17, 19, 21, 31, 33, 64} {
		mnemonic, err := encodeSecrets(make([]byte, n))
		if err == nil {
			t.Fatalf("encodeSecrets(%d bytes) should have failed", n)
		}
		if mnemonic != "" {
			t.Fatalf("encodeSecrets(%d bytes) returned %q on error", n, mnemonic)
		}
	}
}
