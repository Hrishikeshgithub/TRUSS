package status

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteReadRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "status.json")
	in := Status{NATMapping: "independent", Reflexive: "203.0.113.9:5000", Peers: []Peer{
		{Name: "phone", VirtualIP: "100.64.0.2", Path: "direct", DirectAddr: "203.0.113.5:6000", RTTMillis: 12.5, FoundAfterMs: 2300},
		{Name: "server", VirtualIP: "100.64.0.3", Path: "relay"},
	}}
	if err := Write(p, in); err != nil {
		t.Fatal(err)
	}
	out, err := Read(p)
	if err != nil {
		t.Fatal(err)
	}
	if out.Updated == "" || out.NATMapping != "independent" || len(out.Peers) != 2 ||
		out.Peers[0].Path != "direct" || out.Peers[0].FoundAfterMs != 2300 || out.Peers[1].Path != "relay" {
		t.Fatalf("%+v", out)
	}
}

func TestReadMissing(t *testing.T) {
	if _, err := Read(filepath.Join(t.TempDir(), "none.json")); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("err = %v, want ErrNotRunning", err)
	}
}

func TestWriteLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "status.json")
	for i := 0; i < 3; i++ {
		if err := Write(p, Status{}); err != nil {
			t.Fatal(err)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("%d entries, want only status.json", len(entries))
	}
}
