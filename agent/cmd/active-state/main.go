package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"net-monitor-agent/internal/activestate"
)

func main() {
	token := os.Getenv("ACTIVE_STATE_TOKEN")
	if token == "" {
		log.Fatal("ACTIVE_STATE_TOKEN environment variable is required")
	}

	address := os.Getenv("ACTIVE_STATE_LISTEN")
	if address == "" {
		address = "127.0.0.1:8085"
	}

	store := activestate.New()

	handler, err := activestate.NewHTTPHandler(store, token)
	if err != nil {
		log.Fatalf("HTTP handler: %v", err)
	}

	server := &http.Server{
		Addr:              address,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(
		context.Background(),
		syscall.SIGINT,
		syscall.SIGTERM,
	)
	defer stop()

	serverErrors := make(chan error, 1)

	go func() {
		err := server.ListenAndServe()
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		serverErrors <- err
	}()

	log.Printf("[ACTIVE STATE] Starting HTTP server on %s", address)

	select {
	case <-ctx.Done():
		log.Println("[ACTIVE STATE] Shutdown requested")

	case err := <-serverErrors:
		if err != nil {
			log.Fatalf("[ACTIVE STATE] HTTP server failed: %v", err)
		}
		return
	}

	shutdownCtx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)
	defer cancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("[ACTIVE STATE] Shutdown error: %v", err)
	}

	log.Println("[ACTIVE STATE] Stopped")
}
