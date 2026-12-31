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
	"runtime"
	"syscall"
	"time"

	"github.com/Git1946/MemScope/internal/analyzer"
	"github.com/Git1946/MemScope/internal/server"
	"github.com/Git1946/MemScope/internal/sysinfo"
)

func main() {
	port := flag.Int("port", 0, "Local HTTP port (0 = auto-select free port)")
	demo := flag.Bool("demo", false, "Run in interactive Windows 11 demo simulation mode")
	noBrowser := flag.Bool("no-browser", false, "Start local web server without opening app window")
	keepAlive := flag.Bool("keep-alive", false, "Do not auto-exit after the desktop UI window closes")
	flag.Parse()

	// Bind strictly to loopback 127.0.0.1 for security
	addr := fmt.Sprintf("127.0.0.1:%d", *port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("Failed to listen on %s: %v", addr, err)
	}
	actualAddr := ln.Addr().String()
	url := "http://" + actualAddr

	provider := sysinfo.NewProvider(*demo)
	aiSvc := analyzer.NewAIService()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srvHandler := server.New(provider, aiSvc, cancel)
	httpServer := &http.Server{
		Handler:           srvHandler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	// Listen for OS signals
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case <-sigCh:
			cancel()
		case <-ctx.Done():
		}
	}()

	// Auto-exit watchdog when launched as a desktop app window on Windows:
	// relies on persistent SSE (/api/events) TCP streams instead of setInterval heartbeats,
	// so minimizing or switching away (e.g. to copy an API key) NEVER triggers false exits.
	// Only exits once ALL UI windows have actually closed and stayed disconnected for 25s.
	if !*keepAlive && !*noBrowser && runtime.GOOS == "windows" {
		go func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			started := time.Now()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					everConnected, active, last := srvHandler.ClientPresence()
					if active > 0 {
						continue
					}
					if everConnected && time.Since(last) > 25*time.Second {
						cancel()
						return
					}
					if !everConnected && time.Since(started) > 120*time.Second {
						cancel()
						return
					}
				}
			}
		}()
	}

	// Serve HTTP in background
	errCh := make(chan error, 1)
	go func() {
		if err := httpServer.Serve(ln); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	log.Printf("MemScope listening on %s", url)

	if !*noBrowser {
		launchAppWindow(url)
	}

	select {
	case <-ctx.Done():
	case err := <-errCh:
		if err != nil {
			log.Printf("HTTP server error: %v", err)
		}
	}

	srvHandler.CloseStreams()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer shutdownCancel()
	_ = httpServer.Shutdown(shutdownCtx)
}
