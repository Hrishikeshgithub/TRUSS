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
	"path/filepath"
	"syscall"
	"time"

	"github.com/Hrishikeshgithub/TRUSS/agent/internal/daemon"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/platform"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/state"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/tunnel"
	"github.com/Hrishikeshgithub/TRUSS/internal/version"
)

func main() {
	iface := flag.String("iface", "truss0", "name of the network interface to create")
	mtu := flag.Int("mtu", 1280, "interface MTU")
	poll := flag.Duration("poll", 5*time.Second, "how often to refresh the peer list")
	relayOnly := flag.Bool("relay-only", false, "never try direct connections; send everything through the relay")
	udpPort := flag.Int("udp-port", 0, "UDP port for direct connections (0 = pick a free port)")
	punch := flag.String("punch", "synchronized", "how to search for direct paths: synchronized or continuous")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *punch != "synchronized" && *punch != "continuous" {
		println("trussd: --punch must be synchronized or continuous")
		os.Exit(2)
	}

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

	stateDir, err := state.Dir()
	if err != nil {
		log.Error("cannot find the state directory", "error", err)
		os.Exit(1)
	}

	log.Info("trussd starting", "version", version.Version, "device", id.Name, "server", id.Server)
	if err := daemon.Run(ctx, daemon.Options{
		Identity:      *id,
		EnrollKey:     enrollKey,
		InterfaceName: *iface,
		MTU:           *mtu,
		PollInterval:  *poll,
		DisableDirect: *relayOnly,
		ListenPort:    uint16(*udpPort),
		PunchStrategy: tunnel.PunchStrategy(*punch),
		StatusPath:    filepath.Join(stateDir, "status.json"),
		Logger:        log,
		OpenTUN:       platform.OpenTUN,
	}); err != nil {
		log.Error("trussd stopped", "error", err)
		os.Exit(1)
	}
}
