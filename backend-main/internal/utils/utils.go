package utils

import (
	"crypto/rsa"
	"log"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func loadPrivateKey() *rsa.PrivateKey {
	keyBytes, _ := os.ReadFile("private.pem")
	key, _ := jwt.ParseRSAPrivateKeyFromPEM(keyBytes)
	return key
}

func LoadPublicKey() *rsa.PublicKey{
	keyBytes, err := os.ReadFile("public.pem")
	if err != nil {
		log.Fatalf("Failed to read public.pem: %v", err)
	}
	key, _ := jwt.ParseRSAPublicKeyFromPEM(keyBytes)
	return key
}

//Claims struct
type LicenseClaims struct{
	LicenseKey string `json:"license_key"`
	Fingerprint string `json:"fingerprint"`
	jwt.RegisteredClaims
}

func SignFingerprint(fingerprint string, licenseKey string) (string, error) {
	claims := LicenseClaims{
		LicenseKey: licenseKey,
		Fingerprint: fingerprint,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(30 * 24 * time.Hour)),
			IssuedAt: jwt.NewNumericDate(time.Now()),
			Issuer: "backend-main",
			Subject: licenseKey,
		},
	}
	privateKey := loadPrivateKey()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	return token.SignedString(privateKey)
}
