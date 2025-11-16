package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	encryptCmd := flag.NewFlagSet("encrypt", flag.ExitOnError)
	decryptCmd := flag.NewFlagSet("decrypt", flag.ExitOnError)

	// ----- encrypt flags -----
	encIn := encryptCmd.String("in", "", "Input file **or directory** (required)")
	encOut := encryptCmd.String("out", "", "Encrypted output file (default: <input>.enc)")
	encKey := encryptCmd.String("key", "key.txt", "File to save encryption key")

	// ----- decrypt flags -----
	decIn := decryptCmd.String("in", "", "Encrypted input file (required)")
	decKey := decryptCmd.String("key", "key.txt", "Encryption key file (required)")
	decOut := decryptCmd.String("out", "", "Decrypted output file/dir (default: decrypted<input-base>)")

	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "encrypt":
		encryptCmd.Parse(os.Args[2:])
		if *encIn == "" {
			fmt.Println("Error: -in is required")
			encryptCmd.Usage()
			os.Exit(1)
		}
		doEncrypt(*encIn, *encOut, *encKey)

	case "decrypt":
		decryptCmd.Parse(os.Args[2:])
		if *decIn == "" || *decKey == "" {
			fmt.Println("Error: -in and -key are required")
			decryptCmd.Usage()
			os.Exit(1)
		}
		doDecrypt(*decIn, *decKey, *decOut)

	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("Usage:")
	fmt.Println("  go run main.go encrypt -in <file|dir> [-out <file.enc>] [-key key.txt]")
	fmt.Println("  go run main.go decrypt -in <file.enc> -key key.txt [-out <file|dir>]")
}

// ------------------------------------------------------------
// ENCRYPTION
// ------------------------------------------------------------
func doEncrypt(inputPath, outputPath, keyPath string) {
	// generate a fresh AES-256 key
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}

	info, err := os.Stat(inputPath)
	if err != nil {
		fmt.Printf("Error accessing input: %v\n", err)
		os.Exit(1)
	}

	// default output name
	if outputPath == "" {
		if info.IsDir() {
			dirName := strings.TrimSuffix(filepath.Base(inputPath), string(filepath.Separator))
			outputPath = filepath.Join(".", dirName+".enc")
		} else {
			outputPath = inputPath + ".enc"
		}
	}

	var ciphertext []byte
	if info.IsDir() {
		ciphertext, err = encryptDirectory(inputPath, outputPath, key)
	} else {
		ciphertext, err = encryptFile(inputPath, key)
	}
	if err != nil {
		fmt.Printf("Encryption failed: %v\n", err)
		os.Exit(1)
	}

	if err := os.WriteFile(outputPath, ciphertext, 0644); err != nil {
		fmt.Printf("Error writing %s: %v\n", outputPath, err)
		os.Exit(1)
	}

	// save key as hex
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(key)), 0600); err != nil {
		fmt.Printf("Error writing key: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Encrypted: %s → %s\n", inputPath, outputPath)
	fmt.Printf("Key saved: %s (keep this safe!)\n", keyPath)
}

// encrypt a single file (in-memory)
func encryptFile(path string, key []byte) ([]byte, error) {
	plain, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return aesGCMEncrypt(plain, key)
}

// encrypt a whole directory (tar.gz → encrypt)
func encryptDirectory(dir, outputPath string, key []byte) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)

	err := filepath.Walk(dir, func(filePath string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		// SAFETY: skip output file if inside input dir
		if outputPath != "" {
			absOut, _ := filepath.Abs(outputPath)
			absFile, _ := filepath.Abs(filePath)
			if absFile == absOut {
				return nil
			}
		}

		rel, _ := filepath.Rel(dir, filePath)
		header, err := tar.FileInfoHeader(info, info.Name())
		if err != nil {
			return err
		}
		header.Name = rel
		if info.IsDir() {
			header.Name += "/"
		}

		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}

		f, err := os.Open(filePath)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(tw, f)
		return err
	})
	if err != nil {
		return nil, err
	}
	tw.Close()
	gw.Close()

	return aesGCMEncrypt(buf.Bytes(), key)
}

// ------------------------------------------------------------
// DECRYPTION
// ------------------------------------------------------------
func doDecrypt(inputPath, keyPath, outputPath string) {
	// read & decode key
	keyHex, err := os.ReadFile(keyPath)
	if err != nil {
		fmt.Printf("Error reading key: %v\n", err)
		os.Exit(1)
	}
	key, err := hex.DecodeString(string(bytes.TrimSpace(keyHex)))
	if err != nil {
		fmt.Printf("Invalid key format: %v\n", err)
		os.Exit(1)
	}

	// read ciphertext
	ciphertext, err := os.ReadFile(inputPath)
	if err != nil {
		fmt.Printf("Error reading encrypted file: %v\n", err)
		os.Exit(1)
	}

	plain, err := aesGCMDecrypt(ciphertext, key)
	if err != nil {
		fmt.Printf("Decryption failed (wrong key?): %v\n", err)
		os.Exit(1)
	}

	// decide output name / location
	if outputPath == "" {
		base := filepath.Base(inputPath)
		name := strings.TrimSuffix(base, ".enc")
		outputPath = filepath.Join(filepath.Dir(inputPath), "decrypted_"+name)
	}

	// After decryption: [nonce][gzip][tar]
	// Check gzip magic (1f 8b) after nonce
	if len(plain) > 10 && plain[0] == 0x1f && plain[1] == 0x8b {
		// directory extraction
		if err := extractTarGz(bytes.NewReader(plain), outputPath); err != nil {
			fmt.Printf("Error extracting directory: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Decrypted directory: %s → %s/\n", inputPath, outputPath)
	} else {
		// single file
		if err := os.WriteFile(outputPath, plain, 0644); err != nil {
			fmt.Printf("Error writing file: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Decrypted file: %s → %s\n", inputPath, outputPath)
	}
}

// ------------------------------------------------------------
// LOW-LEVEL CRYPTO
// ------------------------------------------------------------
func aesGCMEncrypt(plain, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

func aesGCMDecrypt(ciphertext, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

// ------------------------------------------------------------
// TAR/GZIP EXTRACTION
// ------------------------------------------------------------
func extractTarGz(r io.Reader, destDir string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}

		target := filepath.Join(destDir, hdr.Name)

		switch hdr.Typeflag {
		case tar.TypeDir:
			// FIXED: Use 0755 instead of hdr.Mode
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_RDWR|os.O_CREATE|os.O_TRUNC, os.FileMode(hdr.Mode))
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, tr); err != nil {
				f.Close()
				return err
			}
			f.Close()
		default:
			// ignore symlinks, etc.
		}
	}
	return nil
}
