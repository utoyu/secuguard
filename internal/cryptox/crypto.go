// Package cryptox 提供 SecuGuard 的国密实现：
//   - 文档容器：SM4-CTR 分块加密 + 每块 HMAC-SM3 完整性校验
//   - 密钥包裹：SM4-CTR + HMAC-SM3
//   - 终端密钥交换：SM2（GB/T 32918.4，C1C3C2）
//   - 口令派生：PBKDF2-HMAC-SM3
package cryptox

import (
	"bufio"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/emmansun/gmsm/sm3"
	"github.com/emmansun/gmsm/sm4"
)

const (
	containerMagic    = "SGC2"
	containerVersion  = byte(2)
	containerAlgoSM4  = byte(1)
	ContainerChunk    = 64 * 1024
	containerHeaderSz = 34
	tagSize           = sm3.Size
)

var ErrNotContainer = errors.New("不是有效的 SecuGuard 加密容器")

// FileMeta 描述一次加解密结果。
type FileMeta struct {
	FileID string
	Size   int64
	Digest string
	Chunks int
}

// ContainerHeader 是容器头信息，用于向服务端申请解密授权。
type ContainerHeader struct {
	FileID    string
	ChunkSize uint32
}

// RandomHex 返回 n 字节随机数的十六进制表示。
func RandomHex(n int) string {
	buf := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)
}

func deriveKey(secret []byte, label byte) []byte {
	h := sm3.New()
	h.Write(secret)
	h.Write([]byte{label})
	return h.Sum(nil)
}

// deriveSM4Key 派生 16 字节 SM4 密钥（SM4 仅支持 128 位密钥）。
func deriveSM4Key(secret []byte, label byte) []byte {
	return deriveKey(secret, label)[:sm4.BlockSize]
}

func sm3Hex(data []byte) string {
	sum := sm3.Sum(data)
	return hex.EncodeToString(sum[:])
}

// HashFileSM3 计算文件摘要。
func HashFileSM3(filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sm3.New()
	buf := make([]byte, 256*1024)
	if _, err := io.CopyBuffer(h, f, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func chunkIV(ivBase []byte, counter uint64) []byte {
	iv := make([]byte, sm4.BlockSize)
	copy(iv, ivBase)
	binary.BigEndian.PutUint64(iv[8:], counter)
	return iv
}

func chunkTag(macKey, fileID []byte, counter uint64, ciphertext []byte) []byte {
	mac := hmac.New(sm3.New, macKey)
	mac.Write(fileID)
	var ctr [8]byte
	binary.BigEndian.PutUint64(ctr[:], counter)
	mac.Write(ctr[:])
	mac.Write(ciphertext)
	return mac.Sum(nil)
}

// IsContainerPath 判断是否为加密容器文件。
func IsContainerPath(p string) bool {
	return strings.HasSuffix(strings.ToLower(p), ".sgc")
}

// ReadContainerHeader 读取容器头。
func ReadContainerHeader(filePath string) (ContainerHeader, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return ContainerHeader{}, err
	}
	defer f.Close()
	header := make([]byte, containerHeaderSz)
	if _, err := io.ReadFull(f, header); err != nil {
		return ContainerHeader{}, ErrNotContainer
	}
	if string(header[:4]) != containerMagic || header[4] != containerVersion {
		return ContainerHeader{}, ErrNotContainer
	}
	return ContainerHeader{
		FileID:    hex.EncodeToString(header[6:22]),
		ChunkSize: binary.BigEndian.Uint32(header[22:26]),
	}, nil
}

// EncryptFile 使用 32 字节 DEK 将明文加密为容器。
func EncryptFile(inPath, outPath string, dek []byte, fileIDHex string) (FileMeta, error) {
	if len(dek) != 32 {
		return FileMeta{}, errors.New("DEK 必须为 32 字节")
	}
	fileID, err := hex.DecodeString(fileIDHex)
	if err != nil || len(fileID) != 16 {
		return FileMeta{}, errors.New("fileId 必须为 16 字节")
	}
	block, err := sm4.NewCipher(deriveSM4Key(dek, 0x01))
	if err != nil {
		return FileMeta{}, err
	}
	macKey := deriveKey(dek, 0x02)
	ivBase := make([]byte, 8)
	if _, err := io.ReadFull(rand.Reader, ivBase); err != nil {
		return FileMeta{}, err
	}

	src, err := os.Open(inPath)
	if err != nil {
		return FileMeta{}, err
	}
	defer src.Close()
	dst, err := os.Create(outPath)
	if err != nil {
		return FileMeta{}, err
	}
	_ = dst.Chmod(0o600)
	defer dst.Close()
	writer := bufio.NewWriterSize(dst, 256*1024)

	header := make([]byte, containerHeaderSz)
	copy(header[:4], containerMagic)
	header[4] = containerVersion
	header[5] = containerAlgoSM4
	copy(header[6:22], fileID)
	binary.BigEndian.PutUint32(header[22:26], ContainerChunk)
	copy(header[26:34], ivBase)
	if _, err := writer.Write(header); err != nil {
		return FileMeta{}, err
	}

	digest := sm3.New()
	buf := make([]byte, ContainerChunk)
	ciphertext := make([]byte, ContainerChunk)
	var counter uint64
	var total int64

	for {
		n, readErr := io.ReadFull(src, buf)
		if n > 0 {
			digest.Write(buf[:n])
			stream := cipher.NewCTR(block, chunkIV(ivBase, counter))
			stream.XORKeyStream(ciphertext[:n], buf[:n])
			if _, err := writer.Write(ciphertext[:n]); err != nil {
				return FileMeta{}, err
			}
			if _, err := writer.Write(chunkTag(macKey, fileID, counter, ciphertext[:n])); err != nil {
				return FileMeta{}, err
			}
			counter++
			total += int64(n)
		}
		if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			break
		}
		if readErr != nil {
			return FileMeta{}, readErr
		}
	}
	if err := writer.Flush(); err != nil {
		return FileMeta{}, err
	}
	if err := dst.Sync(); err != nil {
		return FileMeta{}, err
	}
	return FileMeta{
		FileID: fileIDHex,
		Size:   total,
		Digest: hex.EncodeToString(digest.Sum(nil)),
		Chunks: int(counter),
	}, nil
}

// DecryptFile 解密容器并校验每块 HMAC。
func DecryptFile(inPath, outPath string, dek []byte) (FileMeta, error) {
	if len(dek) != 32 {
		return FileMeta{}, errors.New("DEK 必须为 32 字节")
	}
	src, err := os.Open(inPath)
	if err != nil {
		return FileMeta{}, err
	}
	defer src.Close()

	header := make([]byte, containerHeaderSz)
	if _, err := io.ReadFull(src, header); err != nil {
		return FileMeta{}, ErrNotContainer
	}
	if string(header[:4]) != containerMagic || header[4] != containerVersion {
		return FileMeta{}, ErrNotContainer
	}
	fileID := header[6:22]
	chunkSize := binary.BigEndian.Uint32(header[22:26])
	if chunkSize < 1024 || chunkSize > 8*1024*1024 {
		return FileMeta{}, errors.New("容器分块参数异常")
	}
	ivBase := header[26:34]

	block, err := sm4.NewCipher(deriveSM4Key(dek, 0x01))
	if err != nil {
		return FileMeta{}, err
	}
	macKey := deriveKey(dek, 0x02)

	dst, err := os.Create(outPath)
	if err != nil {
		return FileMeta{}, err
	}
	_ = dst.Chmod(0o600)
	defer dst.Close()
	writer := bufio.NewWriterSize(dst, 256*1024)

	reader := bufio.NewReaderSize(src, 256*1024)
	buf := make([]byte, int(chunkSize)+tagSize)
	plain := make([]byte, chunkSize)
	digest := sm3.New()
	var counter uint64
	var total int64

	for {
		n, readErr := io.ReadFull(reader, buf)
		if n == 0 && readErr == io.EOF {
			break
		}
		if readErr != nil && readErr != io.ErrUnexpectedEOF && readErr != io.EOF {
			return FileMeta{}, readErr
		}
		if n <= tagSize {
			return FileMeta{}, errors.New("容器数据损坏")
		}
		ciphertext := buf[:n-tagSize]
		tag := buf[n-tagSize : n]
		expected := chunkTag(macKey, fileID, counter, ciphertext)
		if !hmac.Equal(tag, expected) {
			return FileMeta{}, errors.New("完整性校验失败：密钥不匹配或文件被篡改")
		}
		stream := cipher.NewCTR(block, chunkIV(ivBase, counter))
		stream.XORKeyStream(plain[:len(ciphertext)], ciphertext)
		if _, err := writer.Write(plain[:len(ciphertext)]); err != nil {
			return FileMeta{}, err
		}
		digest.Write(plain[:len(ciphertext)])
		total += int64(len(ciphertext))
		counter++
		if readErr == io.ErrUnexpectedEOF || readErr == io.EOF {
			break
		}
	}
	if err := writer.Flush(); err != nil {
		return FileMeta{}, err
	}
	return FileMeta{
		FileID: hex.EncodeToString(fileID),
		Size:   total,
		Digest: hex.EncodeToString(digest.Sum(nil)),
		Chunks: int(counter),
	}, nil
}

// WrapKey 用主密钥包裹 DEK，返回 base64(iv||ciphertext||tag)。
func WrapKey(masterKey, dek []byte) (string, error) {
	if len(masterKey) != 32 || len(dek) != 32 {
		return "", errors.New("密钥长度必须为 32 字节")
	}
	block, err := sm4.NewCipher(deriveSM4Key(masterKey, 0x11))
	if err != nil {
		return "", err
	}
	iv := make([]byte, sm4.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}
	ciphertext := make([]byte, len(dek))
	cipher.NewCTR(block, iv).XORKeyStream(ciphertext, dek)
	mac := hmac.New(sm3.New, deriveKey(masterKey, 0x12))
	mac.Write(iv)
	mac.Write(ciphertext)
	out := append(append(iv, ciphertext...), mac.Sum(nil)...)
	return base64.StdEncoding.EncodeToString(out), nil
}

// UnwrapKey 解包 DEK。
func UnwrapKey(masterKey []byte, wrapped string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(wrapped)
	if err != nil {
		return nil, err
	}
	if len(raw) < sm4.BlockSize+1+tagSize {
		return nil, errors.New("包裹密钥格式错误")
	}
	iv := raw[:sm4.BlockSize]
	body := raw[sm4.BlockSize : len(raw)-tagSize]
	tag := raw[len(raw)-tagSize:]
	mac := hmac.New(sm3.New, deriveKey(masterKey, 0x12))
	mac.Write(iv)
	mac.Write(body)
	if !hmac.Equal(tag, mac.Sum(nil)) {
		return nil, errors.New("包裹密钥校验失败")
	}
	block, err := sm4.NewCipher(deriveSM4Key(masterKey, 0x11))
	if err != nil {
		return nil, err
	}
	dek := make([]byte, len(body))
	cipher.NewCTR(block, iv).XORKeyStream(dek, body)
	return dek, nil
}

// -------- 口令派生（PBKDF2-HMAC-SM3） --------

const passwordIterations = 60000

func pbkdf2SM3(password, salt []byte, iterations, keyLen int) []byte {
	var (
		prf       hash.Hash = hmac.New(sm3.New, password)
		hashLen             = prf.Size()
		numBlocks           = (keyLen + hashLen - 1) / hashLen
		buf       [4]byte
		dk        = make([]byte, 0, numBlocks*hashLen)
		u         = make([]byte, hashLen)
		t         = make([]byte, hashLen)
	)
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		buf[0] = byte(block >> 24)
		buf[1] = byte(block >> 16)
		buf[2] = byte(block >> 8)
		buf[3] = byte(block)
		prf.Write(buf[:])
		u = prf.Sum(u[:0])
		copy(t, u)
		for i := 1; i < iterations; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

// HashPassword 生成 PBKDF2-HMAC-SM3 口令哈希。
func HashPassword(password string) string {
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		panic(err)
	}
	dk := pbkdf2SM3([]byte(password), salt, passwordIterations, 32)
	return fmt.Sprintf("pbkdf2-sm3$%d$%s$%s", passwordIterations, hex.EncodeToString(salt), hex.EncodeToString(dk))
}

// VerifyPassword 校验口令。
func VerifyPassword(password, stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sm3" {
		return false
	}
	var iterations int
	if _, err := fmt.Sscanf(parts[1], "%d", &iterations); err != nil || iterations < 1 {
		return false
	}
	salt, err1 := hex.DecodeString(parts[2])
	expected, err2 := hex.DecodeString(parts[3])
	if err1 != nil || err2 != nil {
		return false
	}
	dk := pbkdf2SM3([]byte(password), salt, iterations, len(expected))
	return hmac.Equal(dk, expected)
}

// BaseName 返回跨平台路径的文件名。
func BaseName(p string) string {
	return filepath.Base(strings.ReplaceAll(p, "\\", "/"))
}
