# safe_mnemonic

A minimal BIP39 mnemonic generator written in Go.

Compatible with [python-mnemonic](https://github.com/trezor/python-mnemonic/)
and other BIP39-compliant wallets (English wordlist).

## Installation

```bash
go get github.com/mutalisk999/safe_mnemonic
```

## Usage

```go
package main

import (
	"fmt"
	"log"

	"github.com/mutalisk999/safe_mnemonic"
)

func main() {
	// 128-bit entropy (default), 12 words.
	mnemonic, err := safe_mnemonic.Generate()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(mnemonic)

	// 256-bit entropy, 24 words.
	mnemonic256, err := safe_mnemonic.Generate(256)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(mnemonic256)
}
```

## API

### `func Generate(args ...int) (string, error)`

Generates a BIP39 mnemonic sentence.

* With no argument, uses 128-bit strength (12 words).
* With one argument, `strength` must be one of `128`, `160`, `192`, `224`, `256`,
  producing 12, 15, 18, 21 or 24 words respectively.
* Returns an error for an invalid strength, more than one argument, or if the
  system random number generator fails.

## Security

* Entropy is read directly from the operating system's cryptographically secure
  random number generator via `crypto/rand`. A failure to read random bytes
  returns an error instead of silently continuing.
* Output follows BIP39: the standard English wordlist (2048 words), fixed word
  count (12/15/18/21/24) and a SHA-256 checksum.
* The generated mnemonic is sensitive key material: do not log it, and store
  backups offline.
* This library only generates the mnemonic. Wallet security also depends on
  secure seed derivation (PBKDF2), passphrase handling and backup storage.
