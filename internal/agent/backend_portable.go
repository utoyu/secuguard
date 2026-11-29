//go:build !windows

package agent

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"secuguard/internal/cryptox"
	"secuguard/internal/model"
)

func backendName() string { return "container" }

func defaultScanInterval() time.Duration { return 20 * time.Second }

func prepareBackend(cfg *Config, queue *AuditQueue) error {
	return nil
}

func collectAuditBackend(cfg *Config, queue *AuditQueue) (int64, error) {
	return 0, nil
}

func shouldSkipName(name string) bool {
	return strings.HasPrefix(name, "~$") ||
		strings.HasPrefix(name, ".~") ||
		strings.HasPrefix(name, ".") ||
		name == "Thumbs.db"
}

func scanBackend(cfg *Config, client *Client, queue *AuditQueue) (int, error) {
	if cfg.Policy == nil {
		return 0, nil
	}
	var inventory []FileItem
	count := 0

	for _, root := range cfg.Policy.Paths {
		info, err := os.Stat(root)
		if err != nil || !info.IsDir() {
			continue
		}
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			name := d.Name()
			if d.IsDir() {
				if p != root && (strings.HasPrefix(name, ".") || name == "node_modules") {
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || shouldSkipName(name) || strings.Contains(name, ".sgc.tmp-") {
				return nil
			}
			st, err := d.Info()
			if err != nil {
				return nil
			}
			updatedAt := time.Now().UTC().Format(time.RFC3339)

			if cryptox.IsContainerPath(p) {
				digest := ""
				if cached, ok := cfg.Containers[p]; ok && cached.Size == st.Size() && cached.MTime == st.ModTime().UnixNano() {
					digest = cached.Digest
				} else if dg, err := cryptox.HashFileSM3(p); err == nil {
					digest = dg
					cfg.Containers[p] = ContainerState{Size: st.Size(), MTime: st.ModTime().UnixNano(), Digest: dg}
				}
				inventory = append(inventory, FileItem{
					Path: p, Size: st.Size(), State: "ENCRYPTED", Digest: digest, UpdatedAt: updatedAt,
				})
				count++
				return nil
			}

			if !cfg.Policy.EncryptNewFiles {
				inventory = append(inventory, FileItem{Path: p, Size: st.Size(), State: "PLAINTEXT", UpdatedAt: updatedAt})
				return nil
			}
			if prev, ok := cfg.Processed[p]; ok && prev.MTime == st.ModTime().UnixNano() && prev.Size == st.Size() {
				return nil
			}

			kr, err := client.RequestFileKey(p, st.Size())
			if err != nil {
				queue.Add("ENCRYPT", p, "failed", "申请文件密钥失败："+err.Error())
				inventory = append(inventory, FileItem{Path: p, Size: st.Size(), State: "PLAINTEXT", UpdatedAt: updatedAt})
				return nil
			}
			dek, err := cryptox.SM2Decrypt(cfg.SM2PrivateKey, kr.WrappedKey)
			if err != nil {
				queue.Add("ENCRYPT", p, "failed", "SM2 解封密钥失败："+err.Error())
				return nil
			}
			tmp := p + ".sgc.tmp-" + cryptox.RandomHex(4)
			meta, err := cryptox.EncryptFile(p, tmp, dek, kr.FileID)
			if err != nil {
				_ = os.Remove(tmp)
				queue.Add("ENCRYPT", p, "failed", "加密失败："+err.Error())
				inventory = append(inventory, FileItem{Path: p, Size: st.Size(), State: "PLAINTEXT", UpdatedAt: updatedAt})
				return nil
			}
			out := p + ".sgc"
			if err := os.Rename(tmp, out); err != nil {
				_ = os.Remove(tmp)
				queue.Add("ENCRYPT", p, "failed", "写入容器失败："+err.Error())
				return nil
			}
			if err := os.Remove(p); err != nil {
				queue.Add("ENCRYPT", out, "failed", "无法删除明文："+err.Error())
			} else {
				queue.Add("ENCRYPT", out, "success",
					fmt.Sprintf("SM4-CTR + HMAC-SM3；SM3 摘要 %s", meta.Digest))
			}
			cfg.Processed[p] = FileState{MTime: st.ModTime().UnixNano(), Size: st.Size(), FileID: kr.FileID}
			cfg.Containers[out] = ContainerState{Size: int64(meta.Size), MTime: time.Now().UnixNano(), Digest: meta.Digest}
			inventory = append(inventory, FileItem{
				Path: out, Size: int64(meta.Size), State: "ENCRYPTED", Digest: meta.Digest, UpdatedAt: updatedAt,
			})
			count++
			return nil
		})
	}

	if err := client.PostFiles(inventory); err != nil {
		return count, err
	}
	return count, nil
}

func openDocument(cfg *Config, filePath string, view bool, reason string) error {
	if !cryptox.IsContainerPath(filePath) {
		return fmt.Errorf("仅支持打开 .sgc 加密容器：%s", filePath)
	}
	header, err := cryptox.ReadContainerHeader(filePath)
	if err != nil {
		return err
	}
	client := NewClient(cfg)
	grant, status, err := client.RequestOpen(header.FileID, filePath, reason)
	if err != nil {
		if status == 403 {
			return &DeniedError{Message: err.Error()}
		}
		return err
	}
	dek, err := cryptox.SM2Decrypt(cfg.SM2PrivateKey, grant.WrappedKey)
	if err != nil {
		return fmt.Errorf("解封文件密钥失败：%w", err)
	}
	tempDir, err := os.MkdirTemp("", "secuguard-open-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tempDir)
	base := strings.TrimSuffix(filepath.Base(filePath), filepath.Ext(filePath))
	outPath := filepath.Join(tempDir, base)
	meta, err := cryptox.DecryptFile(filePath, outPath, dek)
	if err != nil {
		return err
	}
	fmt.Printf("已授权解密（审计 %s）\n临时文件：%s\n", grant.AuditID, outPath)

	if view {
		raw, err := os.ReadFile(outPath)
		if err != nil {
			return err
		}
		if isLikelyText(raw) {
			fmt.Println(string(raw))
		} else {
			fmt.Printf("（二进制内容，已解密到临时文件，%d 字节）\n", len(raw))
		}
		return nil
	}

	switch runtime.GOOS {
	case "darwin":
		if err := exec.Command("open", "-W", outPath).Run(); err != nil {
			return fmt.Errorf("打开应用失败：%w", err)
		}
	case "linux":
		if err := exec.Command("xdg-open", outPath).Start(); err != nil {
			return fmt.Errorf("打开应用失败：%w", err)
		}
		fmt.Println("提示：Linux 下未等待应用退出，临时明文将在 30 秒后清理")
		time.Sleep(30 * time.Second)
	default:
		fmt.Printf("请手动打开临时文件：%s\n", outPath)
		return nil
	}

	// 应用退出后，如内容被修改则重新加密回写。
	newDigest, err := cryptox.HashFileSM3(outPath)
	if err == nil && newDigest != meta.Digest {
		tmp := filePath + ".tmp-reenc"
		if _, encErr := cryptox.EncryptFile(outPath, tmp, dek, header.FileID); encErr == nil {
			if err := os.Rename(tmp, filePath); err == nil {
				_ = client.PostAudit([]model.AuditEvent{{
					Action: "ENCRYPT", Path: filePath, Result: "success",
					Process: "SecuGuard Agent", User: currentUser(),
					Detail: "授权打开后检测到修改，已重新加密回写",
				}})
				fmt.Println("检测到文档修改，已重新加密回写")
			}
		}
	}
	return nil
}

func isLikelyText(raw []byte) bool {
	limit := len(raw)
	if limit > 4096 {
		limit = 4096
	}
	for _, b := range raw[:limit] {
		if b == 0 {
			return false
		}
	}
	return true
}
