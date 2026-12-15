// Command truss is the TRUSS command-line client.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Hrishikeshgithub/TRUSS/agent/internal/control"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/keys"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/netcheck"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/state"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/status"
	"github.com/Hrishikeshgithub/TRUSS/internal/stun"
	"github.com/Hrishikeshgithub/TRUSS/internal/version"
)

const usage = `truss - TRUSS command-line client

Usage:
  truss version
  truss ping-server [--server URL]
  truss register [--server URL] [--name NAME]     register this device
  truss status                                    show this device's identity and how it reaches each peer
  truss netcheck [--stun host:port,host:port]     check how this network lets devices connect directly
  truss devices [--server URL]                    list devices in the network
  truss netmap                                    show this device's peers and relay

Environment:
  TRUSS_SERVER       control server URL (default http://127.0.0.1:8080)
  TRUSS_ENROLL_KEY   shared enrollment key, required by register and devices
  TRUSS_STATE_DIR    where the device identity is stored (default: user config dir)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "version":
		fmt.Println("truss", version.String())
	case "ping-server":
		os.Exit(pingServer(args))
	case "register":
		os.Exit(register(args))
	case "status":
		os.Exit(showStatus())
	case "netcheck":
		os.Exit(netCheck(args))
	case "devices":
		os.Exit(devices(args))
	case "netmap":
		os.Exit(netmap())
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
}

func defaultServer() string {
	if s := os.Getenv("TRUSS_SERVER"); s != "" {
		return s
	}
	return "http://127.0.0.1:8080"
}

func newFlags(name string) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	server := fs.String("server", defaultServer(), "control server base URL")
	return fs, server
}

func fail(format string, a ...any) int {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", a...)
	return 1
}

func pingServer(args []string) int {
	fs, server := newFlags("ping-server")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	start := time.Now()
	h, err := control.New(*server).Health(ctx)
	if err != nil {
		return fail("%v", err)
	}
	fmt.Printf("server %s: status=%s version=%s (%.0f ms)\n",
		*server, h.Status, h.Version, float64(time.Since(start).Microseconds())/1000)
	return 0
}

var nonLabel = regexp.MustCompile(`[^a-z0-9-]+`)

// defaultName builds a DNS-label-safe device name from the host name.
func defaultName() string {
	h, err := os.Hostname()
	if err != nil {
		return "device"
	}
	n := nonLabel.ReplaceAllString(strings.ToLower(h), "-")
	n = strings.Trim(n, "-")
	if len(n) > 63 {
		n = strings.Trim(n[:63], "-")
	}
	if n == "" {
		return "device"
	}
	return n
}

func register(args []string) int {
	fs, server := newFlags("register")
	name := fs.String("name", defaultName(), "device name (lowercase letters, digits, hyphens)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if existing, err := state.Load(); err == nil {
		fmt.Printf("already registered as %q (%s) with %s\n", existing.Name, existing.VirtualIP, existing.Server)
		return 0
	} else if !errors.Is(err, state.ErrNotRegistered) {
		return fail("read saved identity: %v", err)
	}

	enrollKey := os.Getenv("TRUSS_ENROLL_KEY")
	if enrollKey == "" {
		return fail("set TRUSS_ENROLL_KEY to the server's enrollment key")
	}

	pair, err := keys.Generate()
	if err != nil {
		return fail("generate key pair: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	dev, _, err := control.New(*server).Register(ctx, enrollKey, control.RegisterRequest{
		Name:          *name,
		NodePublicKey: pair.PublicBase64(),
		OS:            runtime.GOOS,
		AgentVersion:  version.Version,
	})
	if err != nil {
		return fail("%v", err)
	}

	// Only the public key was sent. The private key is saved locally, owner-only.
	if err := state.Save(state.Device{
		Server:     *server,
		DeviceID:   dev.ID,
		Name:       dev.Name,
		VirtualIP:  dev.VirtualIP,
		PrivateKey: pair.PrivateBase64(),
		PublicKey:  pair.PublicBase64(),
	}); err != nil {
		return fail("registered as device %d (%s), but saving the identity failed: %v", dev.ID, dev.VirtualIP, err)
	}
	fmt.Printf("registered %q: id=%d virtual ip=%s\n", dev.Name, dev.ID, dev.VirtualIP)
	return 0
}

func showStatus() int {
	d, err := state.Load()
	if err != nil {
		return fail("%v", err)
	}
	dir, _ := state.Dir()
	fmt.Printf("name:        %s\n", d.Name)
	fmt.Printf("device id:   %d\n", d.DeviceID)
	fmt.Printf("virtual ip:  %s\n", d.VirtualIP)
	fmt.Printf("server:      %s\n", d.Server)
	fmt.Printf("public key:  %s\n", d.PublicKey)
	fmt.Printf("state dir:   %s\n", dir)

	st, err := status.Read(filepath.Join(dir, "status.json"))
	if err != nil {
		fmt.Println("\n(trussd is not running, or has not written its status yet)")
		return 0
	}
	fmt.Printf("\nnetwork:     nat mapping %s", st.NATMapping)
	if st.Reflexive != "" {
		fmt.Printf(", public address %s", st.Reflexive)
	}
	fmt.Printf("\nupdated:     %s\n\n", st.Updated)
	tw := tabwriter.NewWriter(os.Stdout, 0, 8, 2, ' ', 0)
	fmt.Fprintln(tw, "PEER\tVIRTUAL IP\tPATH\tDIRECT ADDRESS\tRTT")
	for _, p := range st.Peers {
		rtt := "-"
		if p.RTTMillis > 0 {
			rtt = fmt.Sprintf("%.1f ms", p.RTTMillis)
		}
		addr := "-"
		if p.DirectAddr != "" {
			addr = p.DirectAddr
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", p.Name, p.VirtualIP, p.Path, addr, rtt)
	}
	_ = tw.Flush()
	return 0
}

// stunQuerier lets netcheck use a plain UDP socket for STUN queries.
type stunQuerier struct{ c *net.UDPConn }

func (s stunQuerier) QuerySTUN(ctx context.Context, server netip.AddrPort) (netip.AddrPort, error) {
	return stun.Query(ctx, s.c, server, 2*time.Second)
}

// netCheck tells you how this network treats UDP: your addresses, your public
// address, and whether your NAT maps ports per destination.
func netCheck(args []string) int {
	fs := flag.NewFlagSet("netcheck", flag.ContinueOnError)
	stunFlag := fs.String("stun", "", "comma-separated STUN servers (default: those the control server advertises)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var servers []string
	if *stunFlag != "" {
		servers = strings.Split(*stunFlag, ",")
	} else {
		d, err := state.Load()
		if err != nil {
			return fail("%v (or pass --stun)", err)
		}
		enrollKey := os.Getenv("TRUSS_ENROLL_KEY")
		if enrollKey == "" {
			return fail("set TRUSS_ENROLL_KEY, or pass --stun host:port,host:port")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		nm, err := control.New(d.Server).Netmap(ctx, enrollKey, d.PublicKey)
		cancel()
		if err != nil {
			return fail("%v", err)
		}
		servers = nm.STUN
	}
	resolved := netcheck.ResolveServers(servers)
	if len(resolved) == 0 {
		return fail("no usable STUN servers; the control server does not advertise any (TRUSS_STUN_ADDR)")
	}

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return fail("open a UDP socket: %v", err)
	}
	defer conn.Close()
	port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rep := netcheck.Run(ctx, stunQuerier{conn}, resolved, port, false, netip.MustParsePrefix("100.64.0.0/10"))

	fmt.Println("local addresses:")
	for _, a := range rep.Local {
		fmt.Printf("  %s\n", a)
	}
	if rep.Reflexive.IsValid() {
		fmt.Printf("public address:  %s\n", rep.Reflexive)
	} else {
		fmt.Println("public address:  unknown (no STUN server answered; is UDP blocked?)")
	}
	fmt.Printf("nat mapping:     %s\n", rep.Mapping)
	switch rep.Mapping {
	case netcheck.MappingIndependent:
		fmt.Println("\nThis network keeps the same public port for every destination. Direct connections to other devices are likely to work.")
	case netcheck.MappingDependent:
		fmt.Println("\nThis network picks a different public port per destination (a \"symmetric\" NAT). Direct connections usually fail; traffic will use the relay.")
	default:
		fmt.Println("\nCould not tell: fewer than two STUN servers answered.")
	}
	return 0
}

func devices(args []string) int {
	fs, server := newFlags("devices")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	enrollKey := os.Getenv("TRUSS_ENROLL_KEY")
	if enrollKey == "" {
		return fail("set TRUSS_ENROLL_KEY to the server's enrollment key")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	list, err := control.New(*server).ListDevices(ctx, enrollKey)
	if err != nil {
		return fail("%v", err)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 8, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tVIRTUAL IP\tOS\tSTATUS")
	for _, d := range list {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n", d.ID, d.Name, d.VirtualIP, d.OS, d.Status)
	}
	_ = tw.Flush()
	return 0
}

func netmap() int {
	d, err := state.Load()
	if err != nil {
		return fail("%v", err)
	}
	enrollKey := os.Getenv("TRUSS_ENROLL_KEY")
	if enrollKey == "" {
		return fail("set TRUSS_ENROLL_KEY to the server's enrollment key")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	nm, err := control.New(d.Server).Netmap(ctx, enrollKey, d.PublicKey)
	if err != nil {
		return fail("%v", err)
	}
	fmt.Printf("this device: %s (%s) in network %s\n", nm.Self.Name, nm.Self.VirtualIP, nm.NetworkCIDR)
	if nm.Relay != nil {
		fmt.Printf("relay:       %s\n", nm.Relay.Addr) // the token is never printed
	} else {
		fmt.Println("relay:       none configured on the server")
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 8, 2, ' ', 0)
	fmt.Fprintln(tw, "\nPEER\tVIRTUAL IP\tOS")
	for _, p := range nm.Peers {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", p.Name, p.VirtualIP, p.OS)
	}
	_ = tw.Flush()
	return 0
}
