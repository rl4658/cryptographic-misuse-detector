// Secure Go cryptography sample — corrected versions for false-positive testing.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
)

// CWE-321 remediated: key loaded from environment variable
var secureKey, _ = hex.DecodeString(os.Getenv("CRYPTO_KEY"))

// CWE-327 remediated: SHA-256
func hashPassword(data []byte) []byte {
	h := sha256.New()
	h.Write(data)
	return h.Sum(nil)
}

// CWE-327/ECB remediated: AES-GCM (authenticated encryption)
func encryptGcm(data []byte) ([]byte, error) {
	block, err := aes.NewCipher(secureKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil { // fresh nonce each call
		return nil, err
	}
	return gcm.Seal(nonce, nonce, data, nil), nil
}

// CWE-329 remediated: fresh random IV per encryption
func encryptCbc(data []byte) ([]byte, error) {
	block, err := aes.NewCipher(secureKey)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, aes.BlockSize)
	if _, err = io.ReadFull(rand.Reader, iv); err != nil { // never reused
		return nil, err
	}
	mode := cipher.NewCBCEncrypter(block, iv)
	out := make([]byte, len(data))
	mode.CryptBlocks(out, data)
	return append(iv, out...), nil
}

// CWE-338 remediated: crypto/rand
func generateKey() ([]byte, error) {
	key := make([]byte, 32) // 256 bits
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	return key, nil
}

// CWE-326 remediated: 256-bit key
func makeAes256Key() ([]byte, error) {
	key := make([]byte, 32)
	_, err := io.ReadFull(rand.Reader, key)
	return key, err
}

func main() {}
