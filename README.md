# BIP39 Mnemonic Utility

A secure, zero-dependency, offline BIP39 mnemonic passphrase generator and verifier written in Go. 

This tool is designed with a strong focus on security and transparency, featuring a unique **Entropy Injection** workflow that allows advanced users to manually inspect and modify raw binary entropy before generating the final mnemonic words.

---

## Key Features

- **Entropy Injection (Pro-centric):** Generate raw, crypto-secure binary bits, save them as human-readable `0`s and `1`s, modify them to add your own entropy, and then calculate the BIP39 checksum.
- **Secure by Design:** Uses `crypto/rand` for cryptographic-grade randomness. Sensitive memory buffers are explicitly wiped (zeroed out) immediately after use.
- **Compact QR Code:** Render a localized, low-profile QR code directly in your terminal using Unicode half-blocks—safe from clipboard sniffing.
- **Three-Tier Verification:** Validate existing mnemonics by checking standard wordlists, word counts, and reverse-calculating the SHA-256 checksum mismatch.
- **Zero Runtime Dependencies:** Fully self-contained single binary. The BIP39 English wordlist is natively embedded via `go:embed`.

---

## Installation & Build

Ensure you have [Go](https://go.dev/) installed, then clone the repository and build the binary:

```bash
# Initialize and fetch dependencies
go mod tidy

# Build the executable
go build -o bip39 main.go
```

### Cross-Compilation
Since this is pure Go with no CGO dependencies, you can compile for any OS/Architecture from your current machine:

```bash
# Target Windows (64-bit)
GOOS=windows GOARCH=amd64 go build -o bip39.exe main.go

# Target Linux (64-bit)
GOOS=linux GOARCH=amd64 go build -o bip39-linux main.go

# Target macOS (M1/M2/M3 ARM-bit)
GOOS=darwin GOARCH=arm64 go build -o bip39-mac main.go
```

---

## CLI Usage & Help Information

### 1. Root Command Help
```bash
$ ./bip39 --help

A secure, offline BIP39 mnemonic utility written in Go.

Usage:
  bip39 [command]

Available Commands:
  check       Verify the validity of mnemonics
  gen         Generate random entropy bits and save to file
  help        Help about any command
  quick       Quickly generate mnemonics and backup entropy
  word        Read entropy.txt and output mnemonics

Flags:
  -h, --help   help for bip39

Use "bip39 [command] --help" for more information about a command.
```

### 2. Generate Raw Entropy (`gen`)
Generates cryptographic random bits (128, 160, 192, 224, 256 bits) and saves them in an 11-bit structural tabular grid inside `entropy.txt`. **Note:** No checksum is calculated at this step; the final group will intentionally look shorter.

```bash
$ ./bip39 gen --help

Generate random entropy bits and save to file

Usage:
  bip39 gen [flags]

Flags:
  -f, --force       Force overwrite without confirmation
  -h, --help        help for gen
  -w, --words int   Mnemonic word count (12, 15, 18, 21, 24) (default 12)
```
**Example Usage:**
```bash
# Generate entropy for a 12-word mnemonic (Saves to entropy.txt)
./bip39 gen -w 12

# Generate for 24 words, forcing overwrite if the file exists
./bip39 gen -w 24 -f
```
*Feel free to open `entropy.txt` in any text editor and manually change any `0` or `1` to inject your own randomness!*

### 3. Parse Entropy to Mnemonic (`word`)
Reads the `entropy.txt` file, extracts raw bits, validates the length, calculates the true SHA-256 BIP39 checksum, appends it, and neatly outputs the aligned words using tabwriters.

```bash
$ ./bip39 word --help

Read entropy.txt and output mnemonics

Usage:
  bip39 word [flags]

Flags:
  -h, --help   help for word
      --qr     Display QR code in terminal
```
**Example Usage:**
```bash
# Output words in a neat 6-column aligned table
./bip39 word

# Output words and display a compact QR code for air-gapped scanning
./bip39 word --qr
```

### 4. One-Click Quick Generation (`quick`)
Bypasses manual file modification to instantly generate both the mnemonic words and the QR code on-screen, while still silently saving a raw binary backup to `entropy.txt`.

```bash
$ ./bip39 quick --help

Quickly generate mnemonics and backup entropy

Usage:
  bip39 quick [flags]

Flags:
  -h, --help        help for quick
      --qr          Display QR code in terminal
  -w, --words int   Mnemonic word count (12, 15, 18, 21, 24) (default 12)
```
**Example Usage:**
```bash
./bip39 quick -w 12 --qr
```

### 5. Mnemonic Validity Check (`check`)
Perform an offline mathematical reverse-engineering check on any mnemonic phrase. It scans for spelling errors, checks formatting/lengths, and runs a checksum integrity matching test.

```bash
$ ./bip39 check --help

Verify the validity of mnemonics

Usage:
  bip39 check [flags]

Flags:
  -h, --help   help for check
```
**Example Usage:**
```bash
./bip39 check
# It will prompt: "Please enter your mnemonics (separated by space or newline):"
```

---

## Technical Specifications

| Mnemonic Length | Raw Entropy | Checksum Size | Total Binary Bits | Grouping Format |
| :--- | :--- | :--- | :--- | :--- |
| **12 Words** | 128 bits | 4 bits | 132 bits | 11 bits $\times$ 12 groups |
| **15 Words** | 160 bits | 5 bits | 165 bits | 11 bits $\times$ 15 groups |
| **18 Words** | 192 bits | 6 bits | 198 bits | 11 bits $\times$ 18 groups |
| **21 Words** | 224 bits | 7 bits | 231 bits | 11 bits $\times$ 21 groups |
| **24 Words** | 256 bits | 8 bits | 264 bits | 11 bits $\times$ 24 groups |

---

## Security Disclaimer

This tool does not connect to the internet, track metrics, or log inputs. However, running this on a compromised, malware-infected machine exposes your secret phrases to screen loggers or physical camera surveillance. For production-tier funds, always run this executable inside an **amnesic air-gapped live OS environment** (e.g., Tails OS) on a machine with permanent hardware disconnections.
