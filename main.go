package main

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"s5m-next/internal/app"
)

//go:embed web
var webFS embed.FS

func run() error {
	logger := slog.Default()
	cfg := app.LoadEnv()
	a, err := app.New(cfg)
	if err != nil {
		return fmt.Errorf("初始化失败: %w", err)
	}
	defer func() {
		if err := a.Close(); err != nil {
			logger.Error("关闭 PostgreSQL 连接池失败", "err", err)
		}
	}()

	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		return fmt.Errorf("静态资源加载失败: %w", err)
	}

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           a.Router(sub),
		ReadHeaderTimeout: 10 * time.Second,
	}

	signalCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.ListenAndServe()
	}()

	logger.Info("S5M Next 已启动", "addr", cfg.Addr)
	select {
	case err := <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("HTTP 服务退出: %w", err)
	case <-signalCtx.Done():
		logger.Info("收到关闭信号，开始优雅关闭")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		_ = srv.Close()
		return fmt.Errorf("HTTP 服务优雅关闭失败: %w", err)
	}
	if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("HTTP 服务关闭后返回错误: %w", err)
	}
	logger.Info("S5M Next 已停止")
	return nil
}

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)
	if err := run(); err != nil {
		logger.Error("S5M Next 退出", "err", err)
		os.Exit(1)
	}
}
