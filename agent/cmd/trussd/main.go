// Command trussd is the TRUSS device agent: it keeps this device connected to
// its private network.
//
// It must run as root (Linux) because it creates a network interface.
// Register the device first with `truss register`.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Hrishikeshgithub/TRUSS/agent/internal/daemon"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/platform"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/state"
	"github.com/Hrishikeshgithub/TRUSS/internal/version"
)

func main() {
	iface := flag.String("iface", "truss0", "name of the network interface to create")
	mtu := flag.Int("mtu", 1280, "interface MTU")
	poll := flag.Duration("poll", 5*time.Second, "how often to refresh the peer list")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		println("trussd", version.String())
		return
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(log)

	id, err := state.Load()
	if err != nil {
		log.Error("cannot start", "error", err)
		os.Exit(1)
	}
	enrollKey := os.Getenv("TRUSS_ENROLL_KEY")
	if enrollKey == "" {
		log.Error("TRUSS_ENROLL_KEY must be set (development stand-in for device credentials)")
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Info("trussd starting", "version", version.Version, "device", id.Name, "server", id.Server)
	if err := daemon.Run(ctx, daemon.Options{
		Identity:      *id,
		EnrollKey:     enrollKey,
		InterfaceName: *iface,
		MTU:           *mtu,
		PollInterval:  *poll,
		Logger:        log,
		OpenTUN:       platform.OpenTUN,
	}); err != nil {
		log.Error("trussd stopped", "error", err)
		os.Exit(1)
	}
}
