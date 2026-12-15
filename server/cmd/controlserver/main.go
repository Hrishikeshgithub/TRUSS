// Command controlserver runs the TRUSS control plane.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Hrishikeshgithub/TRUSS/internal/version"
	"github.com/Hrishikeshgithub/TRUSS/server/internal/api"
	"github.com/Hrishikeshgithub/TRUSS/server/internal/store"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(log)

	addr := os.Getenv("TRUSS_LISTEN_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	dsn := os.Getenv("DATABASE_URL")
	enrollKey := os.Getenv("TRUSS_ENROLL_KEY")
	if dsn == "" || enrollKey == "" {
		log.Error("DATABASE_URL and TRUSS_ENROLL_KEY must both be set (see README)")
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	startCtx, cancelStart := context.WithTimeout(ctx, 30*time.Second)
	st, err := store.New(startCtx, dsn)
	if err == nil {
		err = st.Migrate(startCtx)
	}
	cancelStart()
	if err != nil {
		log.Error("database setup failed", "error", err)
		os.Exit(1)
	}
	defer st.Close()

	srv := &http.Server{
		Addr:              addr,
		Handler:           api.NewRouter(api.Deps{Devices: st, EnrollKey: enrollKey}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Info("control server starting", "addr", addr, "version", version.Version)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("server failed", "error", err)
			stop()
		}
	}()

	<-ctx.Done()
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Error("graceful shutdown failed", "error", err)
		os.Exit(1)
	}
}
