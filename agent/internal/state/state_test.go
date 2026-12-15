package state

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestLoadBeforeSave(t *testing.T) {
	t.Setenv("TRUSS_STATE_DIR", t.TempDir())
	if _, err := Load(); !errors.Is(err, ErrNotRegistered) {
		t.Fatalf("err = %v, want ErrNotRegistered", err)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TRUSS_STATE_DIR", filepath.Join(dir, "nested"))

	want := Device{Server: "http://x", DeviceID: 7, Name: "laptop", VirtualIP: "100.64.0.1", PrivateKey: "priv", PublicKey: "pub"}
	if err := Save(want); err != nil {
		t.Fatal(err)
	}
	got, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if *got != want {
		t.Fatalf("got %+v, want %+v", *got, want)
	}

	// Saving again replaces the file.
	want.Name = "renamed"
	if err := Save(want); err != nil {
		t.Fatal(err)
	}
	got, _ = Load()
	if got.Name != "renamed" {
		t.Fatalf("name = %q, want renamed", got.Name)
	}
}

func TestFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions do not apply on Windows")
	}
	t.Setenv("TRUSS_STATE_DIR", t.TempDir())
	if err := Save(Device{Name: "a"}); err != nil {
		t.Fatal(err)
	}
	dir, _ := Dir()
	info, err := os.Stat(filepath.Join(dir, "device.json"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("device.json mode = %o, want 600", perm)
	}
}

func TestNoLeftoverTempFiles(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TRUSS_STATE_DIR", dir)
	for i := 0; i < 3; i++ {
		if err := Save(Device{Name: "a"}); err != nil {
			t.Fatal(err)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("state dir has %d entries, want only device.json", len(entries))
	}
}
