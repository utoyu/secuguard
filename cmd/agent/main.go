package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"secuguard/internal/agent"
)

const defaultConfigPath = "agent.json"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	var err error
	switch os.Args[1] {
	case "enroll":
		err = runEnroll(os.Args[2:])
	case "run":
		err = runRun(os.Args[2:])
	case "open":
		err = runOpen(os.Args[2:])
	case "status":
		err = runStatus(os.Args[2:])
	case "version":
		fmt.Printf("SecuGuard Agent %s\n", agent.Version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "未知命令：%s\n\n", os.Args[1])
		usage()
		os.Exit(1)
	}
	if err != nil {
		var denied *agent.DeniedError
		if errors.As(err, &denied) {
			fmt.Fprintf(os.Stderr, "已拒绝：%s\n", denied.Message)
			os.Exit(3)
		}
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Print(`SecuGuard 密控终端代理

用法：
  secuguard-agent enroll --server <URL> --token <接入令牌> [--name <终端名>] [--config agent.json]
  secuguard-agent run    [--config agent.json] [--once] [--interval 20]
  secuguard-agent open   <文档.sgc> [--view] [--config agent.json]
  secuguard-agent status [--config agent.json]

平台说明：
  Windows  使用 NTFS EFS 做落盘透明加密，并从安全日志 4663 采集读写审计。
  macOS    使用 .sgc 加密容器，需通过 open 申请授权后打开。
`)
}

func runEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	serverURL := fs.String("server", "http://127.0.0.1:8080", "服务端地址")
	token := fs.String("token", "", "接入令牌")
	name := fs.String("name", "", "终端名称")
	configPath := fs.String("config", defaultConfigPath, "配置文件路径")
	_ = fs.Parse(args)
	if *token == "" {
		return errors.New("缺少 --token（可在管理台「终端接入」生成）")
	}
	return agent.Enroll(agent.EnrollOptions{
		Server: *serverURL, Token: *token, Name: *name, ConfigPath: *configPath,
	})
}

func runRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	configPath := fs.String("config", defaultConfigPath, "配置文件路径")
	once := fs.Bool("once", false, "只执行一个周期后退出（用于验证）")
	interval := fs.Int("interval", 0, "心跳间隔秒数，默认 20")
	_ = fs.Parse(args)
	return agent.Run(agent.RunOptions{ConfigPath: *configPath, Once: *once, Interval: *interval})
}

func runOpen(args []string) error {
	fs := flag.NewFlagSet("open", flag.ExitOnError)
	view := fs.Bool("view", false, "解密后直接输出内容，不启动应用")
	reason := fs.String("reason", "", "打开理由（写入审计）")
	configPath := fs.String("config", defaultConfigPath, "配置文件路径")
	_ = fs.Parse(args)
	file := fs.Arg(0)
	if file == "" {
		return errors.New("缺少待打开的 .sgc 文件路径")
	}
	return agent.Open(agent.OpenOptions{
		ConfigPath: *configPath, File: file, View: *view, Reason: *reason,
	})
}

func runStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	configPath := fs.String("config", defaultConfigPath, "配置文件路径")
	_ = fs.Parse(args)
	return agent.Status(*configPath)
}
