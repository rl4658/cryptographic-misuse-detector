// Vulnerable Go cryptography sample — demonstrates all 6 misuse categories.
// DO NOT USE IN PRODUCTION. For static analysis testing only.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/sha1"
	"math/rand"
)

// CWE-321: Hardcoded cryptographic key
var hardcodedKey = []byte("hardcoded_key_16") // VULN: baked into source

// CWE-327: Weak hash algorithm — MD5
func hashPasswordMd5(data []byte) []byte {
	h := md5.New() // VULN: MD5 is cryptographically broken
	h.Write(data)
	return h.Sum(nil)
}

// CWE-327: Weak hash algorithm — SHA-1
func hashPasswordSha1(data []byte) []byte {
	h := sha1.New() // VULN: SHA-1 collisions known
	h.Write(data)
	return h.Sum(nil)
}

// CWE-327: ECB mode — Go standard library doesn't provide ECB directly,
// but using NewCBCEncrypter with all-zero IV is the closest equivalent.
// This demonstrates manual ECB-like block-by-block encryption.
func encryptEcbLike(data []byte) []byte {
	block, _ := aes.NewCipher(hardcodedKey)
	// VULN: encrypting each block independently (ECB pattern)
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += aes.BlockSize {
		block.Encrypt(out[i:i+aes.BlockSize], data[i:i+aes.BlockSize])
	}
	return out
}

// CWE-329: Static / reused IV
var staticIV = make([]byte, aes.BlockSize) // VULN: all-zero IV, reused every call

func encryptCbc(data []byte) []byte {
	block, _ := aes.NewCipher(hardcodedKey)
	mode := cipher.NewCBCEncrypter(block, staticIV) // VULN: reused IV
	out := make([]byte, len(data))
	mode.CryptBlocks(out, data)
	return out
}

// CWE-338: Insecure PRNG for key material
func generateKey() []byte {
	key := make([]byte, 16)
	for i := range key {
		key[i] = byte(rand.Intn(256)) // VULN: math/rand is not cryptographically secure
	}
	return key
}

// CWE-326: Insufficient key length — only 8 bytes / 64 bits
var weakKey = []byte("weakkey!") // VULN: 64-bit key, well below 128-bit AES minimum

func main() {}
