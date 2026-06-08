package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/mdp/qrterminal/v3"
	"github.com/spf13/cobra"
)

//go:embed english.txt
var englishTxt string

var WordList []string
var WordMap map[string]int

const defaultFilename = "entropy.txt"

func init() {
	// Initialize standard BIP39 word list
	lines := strings.Split(strings.TrimSpace(englishTxt), "\n")
	WordList = make([]string, 0, len(lines))
	for _, line := range lines {
		w := strings.TrimSpace(line)
		if w != "" {
			WordList = append(WordList, w)
		}
	}

	WordMap = make(map[string]int, len(WordList))
	for idx, word := range WordList {
		WordMap[word] = idx
	}
}

func main() {
	var rootCmd = &cobra.Command{
		Use:   "bip39",
		Short: "BIP39 Mnemonic Utility",
		Long:  "A secure, offline BIP39 mnemonic utility written in Go.",
	}

	rootCmd.AddCommand(genCmd())
	rootCmd.AddCommand(wordCmd())
	rootCmd.AddCommand(quickCmd())
	rootCmd.AddCommand(checkCmd())

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

// ==========================================
// Function 1: bip39 gen
// ==========================================
func genCmd() *cobra.Command {
	var words int
	var force bool

	cmd := &cobra.Command{
		Use:   "gen",
		Short: "Generate random entropy bits and save to file",
		Run: func(cmd *cobra.Command, args []string) {
			entropyBits := getEntropyBitsByWords(words)
			if entropyBits == 0 {
				fmt.Println("Error: Word count must be 12, 15, 18, 21, or 24")
				return
			}

			if _, err := os.Stat(defaultFilename); err == nil && !force {
				fmt.Printf("Warning: %s already exists. Overwrite? (y/n): ", defaultFilename)
				reader := bufio.NewReader(os.Stdin)
				input, _ := reader.ReadString('\n')
				input = strings.ToLower(strings.TrimSpace(input))
				if input != "y" && input != "yes" {
					fmt.Println("Operation cancelled.")
					return
				}
			}

			bytesLen := entropyBits / 8
			entropyBytes := make([]byte, bytesLen)
			if _, err := rand.Read(entropyBytes); err != nil {
				fmt.Printf("Crypto Error: %v\n", err)
				return
			}

			var sb strings.Builder
			for _, b := range entropyBytes {
				sb.WriteString(fmt.Sprintf("%08b", b))
			}
			binaryStr := sb.String()

			formattedStr := formatBinaryString(binaryStr)
			err := os.WriteFile(defaultFilename, []byte(formattedStr), 0600)
			if err != nil {
				fmt.Printf("File Error: %v\n", err)
				return
			}

			for i := range entropyBytes {
				entropyBytes[i] = 0
			}

			fmt.Printf("Success: Entropy saved to %s (%d bits)\n", defaultFilename, entropyBits)
		},
	}

	cmd.Flags().IntVarP(&words, "words", "w", 12, "Mnemonic word count (12, 15, 18, 21, 24)")
	cmd.Flags().BoolVarP(&force, "force", "f", false, "Force overwrite without confirmation")
	return cmd
}

// ==========================================
// Function 2: bip39 word
// ==========================================
func wordCmd() *cobra.Command {
	var qrEnabled bool

	cmd := &cobra.Command{
		Use:   "word",
		Short: "Read entropy.txt and output mnemonics",
		Run: func(cmd *cobra.Command, args []string) {
			if _, err := os.Stat(defaultFilename); os.IsNotExist(err) {
				fmt.Printf("Error: %s not found. Run 'bip39 gen' first.\n", defaultFilename)
				return
			}

			content, err := os.ReadFile(defaultFilename)
			if err != nil {
				fmt.Printf("File Error: %v\n", err)
				return
			}

			binaryStr := cleanBinaryString(string(content))
			bitsLen := len(binaryStr)

			if bitsLen != 128 && bitsLen != 160 && bitsLen != 192 && bitsLen != 224 && bitsLen != 256 {
				fmt.Printf("Error: Invalid bits length %d in %s\n", bitsLen, defaultFilename)
				return
			}

			mnemonics := generateMnemonicFromEntropy(binaryStr)
			printMnemonics(mnemonics, cmd.OutOrStdout())

			if qrEnabled {
				printQRCode(strings.Join(mnemonics, " "), cmd.OutOrStdout())
			}
		},
	}

	cmd.Flags().BoolVar(&qrEnabled, "qr", false, "Display QR code in terminal")
	return cmd
}

// ==========================================
// Function 3: bip39 quick
// ==========================================
func quickCmd() *cobra.Command {
	var words int
	var qrEnabled bool

	cmd := &cobra.Command{
		Use:   "quick",
		Short: "Quickly generate mnemonics and backup entropy",
		Run: func(cmd *cobra.Command, args []string) {
			entropyBits := getEntropyBitsByWords(words)
			if entropyBits == 0 {
				fmt.Println("Error: Word count must be 12, 15, 18, 21, or 24")
				return
			}

			bytesLen := entropyBits / 8
			entropyBytes := make([]byte, bytesLen)
			if _, err := rand.Read(entropyBytes); err != nil {
				fmt.Printf("Crypto Error: %v\n", err)
				return
			}

			var sb strings.Builder
			for _, b := range entropyBytes {
				sb.WriteString(fmt.Sprintf("%08b", b))
			}
			binaryStr := sb.String()

			formattedStr := formatBinaryString(binaryStr)
			_ = os.WriteFile(defaultFilename, []byte(formattedStr), 0600)

			mnemonics := generateMnemonicFromEntropy(binaryStr)
			
			for i := range entropyBytes {
				entropyBytes[i] = 0
			}

			fmt.Printf("Success: Entropy backup saved to %s\n\n", defaultFilename)
			printMnemonics(mnemonics, cmd.OutOrStdout())

			if qrEnabled {
				printQRCode(strings.Join(mnemonics, " "), cmd.OutOrStdout())
			}
		},
	}

	cmd.Flags().IntVarP(&words, "words", "w", 12, "Mnemonic word count (12, 15, 18, 21, 24)")
	cmd.Flags().BoolVar(&qrEnabled, "qr", false, "Display QR code in terminal")
	return cmd
}

// ==========================================
// Function 4: bip39 check
// ==========================================
func checkCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Verify the validity of mnemonics",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println("Please enter your mnemonics (separated by space or newline):")
			reader := bufio.NewReader(os.Stdin)
			input, _ := reader.ReadString('\n')
			
			for reader.Buffered() > 0 {
				next, _ := reader.ReadString('\n')
				input += next
			}

			words := cleanMnemonicInput(input)
			wordsLen := len(words)

			if wordsLen != 12 && wordsLen != 15 && wordsLen != 18 && wordsLen != 21 && wordsLen != 24 {
				fmt.Printf("Verification Failed: Word count is %d (must be 12, 15, 18, 21, 24)\n", wordsLen)
				return
			}

			var binaryBuilder strings.Builder
			for i, w := range words {
				idx, exists := WordMap[w]
				if !exists {
					fmt.Printf("Verification Failed: Word '%s' at position %d is not in BIP39 wordlist\n", w, i+1)
					return
				}
				binaryBuilder.WriteString(fmt.Sprintf("%011b", idx))
			}
			allBits := binaryBuilder.String()

			checksumLen := wordsLen / 3
			entropyLen := wordsLen*11 - checksumLen

			embeddedEntropy := allBits[:entropyLen]
			embeddedChecksum := allBits[entropyLen:]

			entropyBytes := make([]byte, entropyLen/8)
			for i := 0; i < len(entropyBytes); i++ {
				byteStr := embeddedEntropy[i*8 : (i+1)*8]
				val, _ := strconv.ParseUint(byteStr, 2, 8)
				entropyBytes[i] = byte(val)
			}

			hash := sha256.Sum256(entropyBytes)
			var hashSb strings.Builder
			for _, b := range hash {
				hashSb.WriteString(fmt.Sprintf("%08b", b))
			}
			calculatedChecksum := hashSb.String()[:checksumLen]

			if embeddedChecksum != calculatedChecksum {
				fmt.Println("Verification Failed: Words are valid, but CHECKSUM DOES NOT MATCH.")
				return
			}

			fmt.Printf("Success: Valid %d-word BIP39 mnemonic passphrase.\n", wordsLen)
		},
	}
	return cmd
}

// ==========================================
// 🛠️ Helper Utilities
// ==========================================

func getEntropyBitsByWords(words int) int {
	switch words {
	case 12: return 128
	case 15: return 160
	case 18: return 192
	case 21: return 224
	case 24: return 256
	default: return 0
	}
}

func formatBinaryString(binaryStr string) string {
	var chunks []string
	for i := 0; i < len(binaryStr); i += 11 {
		end := i + 11
		if end > len(binaryStr) {
			end = len(binaryStr)
		}
		chunks = append(chunks, binaryStr[i:end])
	}

	var result strings.Builder
	for i, chunk := range chunks {
		result.WriteString(chunk)
		if i < len(chunks)-1 {
			if (i+1)%6 == 0 {
				result.WriteString("\n")
			} else {
				result.WriteString(" ")
			}
		}
	}
	return result.String()
}

func cleanBinaryString(input string) string {
	var sb strings.Builder
	for _, r := range input {
		if r == '0' || r == '1' {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

func cleanMnemonicInput(input string) []string {
	r := strings.NewReplacer("\n", " ", "\r", " ", ",", " ")
	sanitized := r.Replace(input)
	
	fields := strings.Fields(sanitized)
	var words []string
	for _, f := range fields {
		f = strings.ToLower(strings.TrimSpace(f))
		if f == "" || isNumeric(f) || strings.HasSuffix(f, ".") {
			continue
		}
		words = append(words, f)
	}
	return words
}

func isNumeric(s string) bool {
	_, err := strconv.Atoi(strings.TrimSuffix(s, "."))
	return err == nil
}

func generateMnemonicFromEntropy(entropyStr string) []string {
	entropyLen := len(entropyStr)
	checksumLen := entropyLen / 32

	entropyBytes := make([]byte, entropyLen/8)
	for i := 0; i < len(entropyBytes); i++ {
		byteStr := entropyStr[i*8 : (i+1)*8]
		val, _ := strconv.ParseUint(byteStr, 2, 8)
		entropyBytes[i] = byte(val)
	}

	hash := sha256.Sum256(entropyBytes)
	var hashSb strings.Builder
	for _, b := range hash {
		hashSb.WriteString(fmt.Sprintf("%08b", b))
	}
	checksumStr := hashSb.String()[:checksumLen]

	fullBits := entropyStr + checksumStr

	var mnemonics []string
	for i := 0; i < len(fullBits); i += 11 {
		idx, _ := strconv.ParseUint(fullBits[i:i+11], 2, 11)
		mnemonics = append(mnemonics, WordList[idx])
	}
	return mnemonics
}

func printMnemonics(mnemonics []string, w io.Writer) {
	fmt.Fprintln(w, "BIP39 Mnemonic Words:")
	fmt.Fprintln(w, "--------------------------------------------------------------------------------")
	
	// Minwidth: 14, tabwidth: 0, padding: 2, padding character: space
	tw := tabwriter.NewWriter(w, 14, 0, 2, ' ', 0)
	
	for i, word := range mnemonics {
		fmt.Fprintf(tw, "%s\t", word)
		if (i+1)%6 == 0 || i == len(mnemonics)-1 {
			fmt.Fprintln(tw, "")
		}
	}
	tw.Flush() 
	fmt.Fprintln(w, "--------------------------------------------------------------------------------")
}

func printQRCode(text string, w io.Writer) {
	fmt.Fprintln(w, "\nQR Code (Scan with your cold wallet):")
	config := qrterminal.Config{
		Level:      qrterminal.M,
		Writer:     w,
		HalfBlocks: true, 
		QuietZone:  2,
	}
	qrterminal.GenerateWithConfig(text, config)
}
