package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func Serve(host string, port int, staticDirFlag string) {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/health", handleHealth)
	mux.HandleFunc("/health", handleHealth)
	mux.HandleFunc("/api/vuln-plugins", handleVulnPlugins)
	mux.HandleFunc("/api/check", handleCheck)
	mux.HandleFunc("/check", handleCheck)
	mux.HandleFunc("/api/check-batch", handleCheckBatch)
	mux.HandleFunc("/check-batch", handleCheckBatch)
	mux.HandleFunc("/api/scan-vuln", handleScanVuln)
	mux.HandleFunc("/api/exploit", handleExploit)
	mux.HandleFunc("/api/exploit-parallel", handleParallel)
	mux.HandleFunc("/api/upload-shell", handleUploadShell)

	dir := staticDir(staticDirFlag)
	if dir != "" {
		fs := http.FileServer(http.Dir(dir))
		mux.Handle("/", fs)
	} else {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 200, map[string]any{
				"status": "ok", "note": "engine only - no index.html found, pass -static <dir>",
				"endpoints": []string{"/api/health", "/api/check", "/api/check-batch",
					"/api/scan-vuln", "/api/exploit", "/api/exploit-parallel", "/api/upload-shell",
					"/api/vuln-plugins"},
			})
		})
	}

	srv := &http.Server{
		Addr:              fmt.Sprintf("%s:%d", host, port),
		Handler:           withLogging(mux),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		<-sig
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	if dir != "" {
		abs, _ := filepath.Abs(dir)
		log.Printf("static: %s", abs)
	}
	log.Printf("wp-cobacoba engine on http://%s:%d  (exploits: %v)", host, port, sortedKeys(VulnerablePlugins))
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func withLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		if r.URL.Path != "/api/health" && r.URL.Path != "/health" {
			log.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start).Round(time.Millisecond))
		}
	})
}
