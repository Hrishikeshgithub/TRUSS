// Command relayserver runs the TRUSS relay.
//
// Environment:
//
//	TRUSS_RELAY_SECRET     required, at least 16 characters; shared with the control server
//	TRUSS_RELAY_LISTEN     listen address (default 127.0.0.1:8443)
//	TRUSS_RELAY_TLS_CERT   optional PEM certificate; with TRUSS_RELAY_TLS_KEY enables TLS
//	TRUSS_RELAY_TLS_KEY    optional PEM private key
//	TRUSS_STUN_LISTEN      comma-separated UDP addresses for the built-in STUN server
//	                       (default 127.0.0.1:3478,127.0.0.1:3479). Two ports let devices
//	                       detect whether their NAT maps ports per destination.
package main

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Hrishikeshgithub/TRUSS/internal/relay"
	"github.com/Hrishikeshgithub/TRUSS/internal/stun"
	"github.com/Hrishikeshgithub/TRUSS/internal/version"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(log)

	secret := os.Getenv("TRUSS_RELAY_SECRET")
	if len(secret) < 16 {
		log.Error("TRUSS_RELAY_SECRET must be set to at least 16 characters")
		os.Exit(1)
	}
	addr := os.Getenv("TRUSS_RELAY_LISTEN")
	if addr == "" {
		addr = "127.0.0.1:8443"
	}

	srv, err := relay.New(relay.Config{Secret: []byte(secret), Logger: log})
	if err != nil {
		log.Error("relay setup failed", "error", err)
		os.Exit(1)
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Error("listen failed", "addr", addr, "error", err)
		os.Exit(1)
	}
	mode := "tcp"
	if certFile, keyFile := os.Getenv("TRUSS_RELAY_TLS_CERT"), os.Getenv("TRUSS_RELAY_TLS_KEY"); certFile != "" || keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			log.Error("load TLS certificate failed", "error", err)
			os.Exit(1)
		}
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		mode = "tls"
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	stunAddrs := os.Getenv("TRUSS_STUN_LISTEN")
	if stunAddrs == "" {
		stunAddrs = "127.0.0.1:3478,127.0.0.1:3479"
	}
	for _, a := range strings.Split(stunAddrs, ",") {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		pc, err := net.ListenPacket("udp4", a)
		if err != nil {
			log.Error("STUN listen failed", "addr", a, "error", err)
			os.Exit(1)
		}
		defer pc.Close()
		go func() { _ = stun.Serve(pc) }()
		log.Info("STUN server listening", "addr", a)
	}

	go func() {
		log.Info("relay starting", "addr", addr, "mode", mode, "version", version.Version)
		if err := srv.Serve(ln); err != nil {
			log.Error("relay stopped", "error", err)
			stop()
		}
	}()

	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			st := srv.Stats()
			log.Info("relay stats", "connections", st.Connections, "forwarded", st.PacketsForwarded,
				"bytes", st.BytesForwarded, "dropped_full", st.DroppedQueueFull,
				"dropped_unknown", st.DroppedUnknown, "dropped_rate", st.DroppedRate, "denied", st.Denied)
		case <-ctx.Done():
			log.Info("relay shutting down")
			srv.Shutdown()
			return
		}
	}
}
