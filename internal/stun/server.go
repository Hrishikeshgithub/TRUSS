package stun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

// Serve answers STUN Binding requests on conn until conn is closed. It never
// replies to anything else, and a reply is always smaller than 40 bytes, so it
// is of no use as a traffic amplifier.
func Serve(conn net.PacketConn) error {
	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		tx, err := ParseRequest(buf[:n])
		if err != nil {
			continue
		}
		ua, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		_, _ = conn.WriteTo(BuildResponse(tx, ua.AddrPort()), from)
	}
}

// Query sends a Binding request from conn to server and returns the reflexive
// address the server saw. It reads from conn, so use it on a socket nothing
// else is reading (the agent's WireGuard socket has its own built-in query).
func Query(ctx context.Context, conn *net.UDPConn, server netip.AddrPort, timeout time.Duration) (netip.AddrPort, error) {
	tx := NewTxID()
	req := BuildRequest(tx)
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetReadDeadline(deadline)
	defer conn.SetReadDeadline(time.Time{})

	buf := make([]byte, 1500)
	for attempt := 0; ; attempt++ {
		if _, err := conn.WriteToUDPAddrPort(req, server); err != nil {
			return netip.AddrPort{}, err
		}
		// Wait up to 500 ms for the answer, then retransmit (UDP can lose packets).
		step := time.Now().Add(500 * time.Millisecond)
		if step.After(deadline) {
			step = deadline
		}
		_ = conn.SetReadDeadline(step)
		for {
			if err := ctx.Err(); err != nil {
				return netip.AddrPort{}, err
			}
			n, _, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					break
				}
				return netip.AddrPort{}, err
			}
			rtx, addr, err := ParseResponse(buf[:n])
			if err != nil || rtx != tx {
				continue // not our answer
			}
			return addr, nil
		}
		if !time.Now().Before(deadline) {
			return netip.AddrPort{}, context.DeadlineExceeded
		}
	}
}
