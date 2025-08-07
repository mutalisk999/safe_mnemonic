package safe_mnemonic

import (
	"fmt"
	"testing"
)

func TestGenerate(t *testing.T) {
	mnemonicList, err := Generate()
	if err != nil {
		t.Fatal(err)
	} else {
		fmt.Println(mnemonicList)
	}

	mnemonicList, err = Generate(256)
	if err != nil {
		t.Fatal(err)
	} else {
		fmt.Println(mnemonicList)
	}
}
