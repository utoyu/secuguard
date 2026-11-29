package cryptox_test

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/emmansun/gmsm/sm3"
	"github.com/emmansun/gmsm/sm4"

	"secuguard/internal/cryptox"
)

func TestSM3KnownVector(t *testing.T) {
	got := sm3.Sum([]byte("abc"))
	want := "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
	if hex.EncodeToString(got[:]) != want {
		t.Fatalf("SM3(abc) = %x, want %s", got, want)
	}
}

func TestSM4KnownVector(t *testing.T) {
	key, _ := hex.DecodeString("0123456789abcdeffedcba9876543210")
	block, err := sm4.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, sm4.BlockSize)
	block.Encrypt(out, key)
	want := "681edf34d206965e86b3e94f536e4246"
	if hex.EncodeToString(out) != want {
		t.Fatalf("SM4 加密结果 = %x, want %s", out, want)
	}
}

func TestContainerRoundTripAndTamper(t *testing.T) {
	dir := t.TempDir()
	plainPath := filepath.Join(dir, "报价单.txt")
	containerPath := filepath.Join(dir, "报价单.txt.sgc")
	plain := make([]byte, 200_000+123)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	content := append([]byte("SecuGuard 国密容器测试\n"), plain...)
	if err := os.WriteFile(plainPath, content, 0o600); err != nil {
		t.Fatal(err)
	}
	dek := make([]byte, 32)
	_, _ = rand.Read(dek)
	fileID := cryptox.RandomHex(16)

	meta, err := cryptox.EncryptFile(plainPath, containerPath, dek, fileID)
	if err != nil {
		t.Fatalf("加密失败：%v", err)
	}
	if meta.Chunks < 3 {
		t.Fatalf("分块数异常：%d", meta.Chunks)
	}
	header, err := cryptox.ReadContainerHeader(containerPath)
	if err != nil {
		t.Fatal(err)
	}
	if header.FileID != fileID {
		t.Fatalf("fileId 不匹配：%s != %s", header.FileID, fileID)
	}

	outPath := filepath.Join(dir, "out.txt")
	if _, err := cryptox.DecryptFile(containerPath, outPath, dek); err != nil {
		t.Fatalf("解密失败：%v", err)
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content) {
		t.Fatal("解密内容与原文不一致")
	}

	// 篡改一个字节，必须被 HMAC-SM3 拒绝。
	raw, err := os.ReadFile(containerPath)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xFF
	if err := os.WriteFile(containerPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cryptox.DecryptFile(containerPath, outPath, dek); err == nil {
		t.Fatal("篡改后的容器应解密失败")
	}
}

func TestWrapUnwrapKey(t *testing.T) {
	master := make([]byte, 32)
	dek := make([]byte, 32)
	_, _ = rand.Read(master)
	_, _ = rand.Read(dek)
	wrapped, err := cryptox.WrapKey(master, dek)
	if err != nil {
		t.Fatal(err)
	}
	out, err := cryptox.UnwrapKey(master, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, dek) {
		t.Fatal("解包后的 DEK 不一致")
	}

	other := make([]byte, 32)
	_, _ = rand.Read(other)
	if _, err := cryptox.UnwrapKey(other, wrapped); err == nil {
		t.Fatal("错误主密钥不应能解包")
	}
}

func TestSM2Envelope(t *testing.T) {
	priv, pub, err := cryptox.GenerateSM2Key()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("SecuGuard file data key 32 bytes!!")
	wrapped, err := cryptox.SM2Encrypt(pub, msg)
	if err != nil {
		t.Fatalf("SM2 加密失败：%v", err)
	}
	out, err := cryptox.SM2Decrypt(priv, wrapped)
	if err != nil {
		t.Fatalf("SM2 解密失败：%v", err)
	}
	if !bytes.Equal(out, msg) {
		t.Fatal("SM2 解密结果不一致")
	}

	priv2, _, _ := cryptox.GenerateSM2Key()
	if _, err := cryptox.SM2Decrypt(priv2, wrapped); err == nil {
		t.Fatal("错误私钥不应能解密")
	}
}

func TestPasswordHash(t *testing.T) {
	hash := cryptox.HashPassword("admin123")
	if !cryptox.VerifyPassword("admin123", hash) {
		t.Fatal("正确口令校验失败")
	}
	if cryptox.VerifyPassword("wrong", hash) {
		t.Fatal("错误口令不应通过")
	}
}
