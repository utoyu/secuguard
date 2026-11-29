package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"secuguard/internal/server"
)

func main() {
	port := flag.Int("port", envInt("PORT", 8080), "监听端口")
	host := flag.String("host", envString("HOST", "0.0.0.0"), "监听地址")
	dataDir := flag.String("data", envString("DATA_DIR", "data"), "数据目录")
	flag.Parse()

	absDir, err := filepath.Abs(*dataDir)
	if err != nil {
		log.Fatalf("数据目录无效：%v", err)
	}
	app, err := server.New(absDir)
	if err != nil {
		log.Fatalf("初始化服务端失败：%v", err)
	}

	addr := net.JoinHostPort(*host, strconv.Itoa(*port))
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           app.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	displayHost := *host
	if displayHost == "0.0.0.0" || displayHost == "::" {
		displayHost = "127.0.0.1"
	}
	fmt.Println("")
	fmt.Println("  SecuGuard 密控 · 文档加密监控平台")
	fmt.Println("  ------------------------------------------------")
	fmt.Printf("  管理台      http://%s:%d\n", displayHost, *port)
	fmt.Printf("  监听地址    %s\n", addr)
	fmt.Printf("  数据目录    %s\n", absDir)
	fmt.Println("  管理员账号  admin")
	if app.BootstrapPassword() {
		fmt.Println("  管理员密码  admin123（默认密码，建议用 ADMIN_PASSWORD 环境变量覆盖）")
	} else {
		fmt.Println("  管理员密码  已由 ADMIN_PASSWORD 环境变量设置")
	}
	fmt.Println("  加密算法    SM4-CTR + HMAC-SM3；密钥交换 SM2；口令派生 PBKDF2-HMAC-SM3")
	fmt.Println("  ------------------------------------------------")
	fmt.Println("  按 Ctrl+C 停止服务")
	fmt.Println("")

	go func() {
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("服务启动失败：%v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	fmt.Println("\n[server] 正在停止…")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(ctx)
}

func envString(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}
