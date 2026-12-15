// Command truss is the TRUSS command-line client.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/Hrishikeshgithub/TRUSS/agent/internal/control"
	"github.com/Hrishikeshgithub/TRUSS/internal/version"
)

const usage = `truss - TRUSS command-line client

Usage:
  truss version
  truss ping-server [--server URL]

The server URL defaults to $TRUSS_SERVER, or http://127.0.0.1:8080.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}

	switch os.Args[1] {
	case "version":
		fmt.Println("truss", version.String())
	case "ping-server":
		os.Exit(pingServer(os.Args[2:]))
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
}

func pingServer(args []string) int {
	def := os.Getenv("TRUSS_SERVER")
	if def == "" {
		def = "http://127.0.0.1:8080"
	}
	fs := flag.NewFlagSet("ping-server", flag.ContinueOnError)
	server := fs.String("server", def, "control server base URL")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	start := time.Now()
	h, err := control.New(*server).Health(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	fmt.Printf("server %s: status=%s version=%s (%.0f ms)\n",
		*server, h.Status, h.Version, float64(time.Since(start).Microseconds())/1000)
	return 0
}
