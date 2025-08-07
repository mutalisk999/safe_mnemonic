# safe_mnemonic

### What is safe_mnemonic
If you are worried that the pseudo-random numbers are not random enough to be safe for generating mnemonics, 
try using safe_mnemonic

Compatible with [python-mnemonic](https://github.com/trezor/python-mnemonic/)

### Why safe_mnemonic is so safe
* Use nanosecond timestamps to participate in calculations
* Loops are computed in 0.1 seconds, and the number of times the loop is executed is randomized for different performance computers and even for the same computer in different states

```go
    func generateSecrets(strength int) []byte {
        tsStart := time.Now().UnixNano()
        hashBytes := make([]byte, 0)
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
```