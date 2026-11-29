package cryptox

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"

	"github.com/emmansun/gmsm/sm2"
)

// GenerateSM2Key 生成 SM2 密钥对，返回私钥（32 字节 hex）与未压缩公钥（04||X||Y hex）。
func GenerateSM2Key() (privateKeyHex, publicKeyHex string, err error) {
	priv, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	d := make([]byte, 32)
	priv.D.FillBytes(d)
	pub := elliptic.Marshal(priv.Curve, priv.X, priv.Y)
	return hex.EncodeToString(d), hex.EncodeToString(pub), nil
}

// ParseSM2PrivateKey 解析 32 字节私钥。
func ParseSM2PrivateKey(privateKeyHex string) (*sm2.PrivateKey, error) {
	raw, err := hex.DecodeString(privateKeyHex)
	if err != nil {
		return nil, err
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("SM2 私钥必须为 32 字节")
	}
	return sm2.NewPrivateKey(raw)
}

// ParseSM2PublicKey 解析未压缩公钥。
func ParseSM2PublicKey(publicKeyHex string) (*ecdsa.PublicKey, error) {
	raw, err := hex.DecodeString(publicKeyHex)
	if err != nil {
		return nil, err
	}
	return sm2.ParseUncompressedPublicKey(raw)
}

// SM2Encrypt 使用终端公钥加密 DEK，返回 base64(C1C3C2 明文拼接)。
func SM2Encrypt(publicKeyHex string, plaintext []byte) (string, error) {
	pub, err := ParseSM2PublicKey(publicKeyHex)
	if err != nil {
		return "", err
	}
	opts := sm2.NewPlainEncrypterOpts(sm2.MarshalUncompressed, sm2.C1C3C2)
	ciphertext, err := sm2.Encrypt(rand.Reader, pub, plaintext, opts)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// SM2Decrypt 使用终端私钥解密。
func SM2Decrypt(privateKeyHex, ciphertextB64 string) ([]byte, error) {
	priv, err := ParseSM2PrivateKey(privateKeyHex)
	if err != nil {
		return nil, err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return nil, err
	}
	return sm2.Decrypt(priv, ciphertext)
}
