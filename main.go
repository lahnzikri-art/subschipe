package main

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

const huruf = "abcdefghijklmnopqrstuvwxyz"

type textRequest struct {
	PlainText string `json:"plain_text" binding:"required"`
	Key       string `json:"key" binding:"required"`
}

func main() {
	r := gin.Default()
	r.Use(cors())

	r.GET("/generate-key", handleGenerateKey)
	r.POST("/encrypt", handleEncrypt)
	r.POST("/decrypt", handleDecrypt)

	if err := r.Run(":8080"); err != nil {
		panic(err)
	}
}

func cors() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Access-Control-Allow-Origin", "*")
		c.Header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		c.Header("Access-Control-Allow-Headers", "Content-Type")

		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}

		c.Next()
	}
}

func handleGenerateKey(c *gin.Context) {
	key, err := generateKey()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"key": key})
}

func handleEncrypt(c *gin.Context) {
	var req textRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	encrypted, err := encrypt(req.PlainText, req.Key)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"encrypted_text": encrypted})
}

func handleDecrypt(c *gin.Context) {
	var req textRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	decrypted, err := decrypt(req.PlainText, req.Key)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"plain_text": decrypted})
}

func generateKey() (string, error) {
	runes := []rune(huruf)

	for i := len(runes) - 1; i > 0; i-- {
		j, err := cryptoRandom(i + 1)
		if err != nil {
			return "", err
		}
		runes[i], runes[j] = runes[j], runes[i]
	}

	return string(runes), nil
}

func cryptoRandom(max int) (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0, fmt.Errorf("generate random number gagal: %w", err)
	}
	return int(n.Int64()), nil
}

func encrypt(plainText, key string) (string, error) {
	if err := validateKey(key); err != nil {
		return "", err
	}

	var builder strings.Builder
	builder.Grow(len(plainText))

	for _, ch := range plainText {
		switch {
		case ch >= 'a' && ch <= 'z':
			idx := ch - 'a'
			builder.WriteByte(key[idx])
		case ch >= 'A' && ch <= 'Z':
			idx := ch - 'A'
			mapped := key[idx]
			builder.WriteByte(byte(mapped - ('a' - 'A')))
		case ch == ' ':
			builder.WriteRune(ch)
		default:
			return "", fmt.Errorf("invalid character '%c', hanya boleh huruf dan spasi", ch)
		}
	}

	return builder.String(), nil
}

func decrypt(cipherText, key string) (string, error) {
	if err := validateKey(key); err != nil {
		return "", err
	}

	reverse := make(map[byte]byte, 26)
	for i := 0; i < 26; i++ {
		reverse[key[i]] = byte('a' + i)
	}

	var builder strings.Builder
	builder.Grow(len(cipherText))

	for _, ch := range cipherText {
		switch {
		case ch >= 'a' && ch <= 'z':
			mapped, ok := reverse[byte(ch)]
			if !ok {
				return "", fmt.Errorf("invalid cipher character '%c'", ch)
			}
			builder.WriteByte(mapped)
		case ch >= 'A' && ch <= 'Z':
			mapped, ok := reverse[byte(ch+('a'-'A'))]
			if !ok {
				return "", fmt.Errorf("invalid cipher character '%c'", ch)
			}
			builder.WriteByte(byte(mapped - ('a' - 'A')))
		case ch == ' ':
			builder.WriteRune(ch)
		default:
			return "", fmt.Errorf("invalid character '%c', only letters and spaces are allowed", ch)
		}
	}

	return builder.String(), nil
}

func validateKey(key string) error {
	if len(key) != 26 {
		return fmt.Errorf("key harus 26 karakter")
	}

	seen := make(map[byte]bool, 26)
	for i := 0; i < 26; i++ {
		ch := key[i]
		if ch < 'a' || ch > 'z' {
			return fmt.Errorf("key hanya boleh lowercase dari hruf a-z")
		}
		if seen[ch] {
			return fmt.Errorf("key ada duplikat huruf '%c'", ch)
		}
		seen[ch] = true
	}

	return nil
}
