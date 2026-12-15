package store

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// newTestStore connects to the database in TRUSS_TEST_DATABASE_URL (skipping the
// test if it is unset) and gives every test its own empty schema.
func newTestStore(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("TRUSS_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TRUSS_TEST_DATABASE_URL not set; skipping database test")
	}
	ctx := context.Background()

	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("test_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		admin.Close()
		t.Fatal(err)
	}

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		admin.Close()
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		admin.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		_, _ = admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
	})

	st := NewFromPool(pool)
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	return st
}

func params(name, key string) RegisterParams {
	return RegisterParams{Network: "default", Name: name, NodePublicKey: key, OS: "linux", AgentVersion: "test"}
}

func TestMigrateIsRepeatable(t *testing.T) {
	st := newTestStore(t)
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("second Migrate failed: %v", err)
	}
}

func TestRegisterAssignsSequentialIPs(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	a, created, err := st.RegisterDevice(ctx, params("laptop", "key-a"))
	if err != nil || !created {
		t.Fatalf("first register: created=%v err=%v", created, err)
	}
	b, created, err := st.RegisterDevice(ctx, params("phone", "key-b"))
	if err != nil || !created {
		t.Fatalf("second register: created=%v err=%v", created, err)
	}
	if a.VirtualIP != netip.MustParseAddr("100.64.0.1") || b.VirtualIP != netip.MustParseAddr("100.64.0.2") {
		t.Fatalf("ips = %v, %v; want 100.64.0.1, 100.64.0.2", a.VirtualIP, b.VirtualIP)
	}
	if a.Status != "registered" || a.Name != "laptop" || a.OS != "linux" {
		t.Fatalf("unexpected device: %+v", a)
	}
}

func TestRegisterIsIdempotentForSameKey(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	first, _, err := st.RegisterDevice(ctx, params("laptop", "key-a"))
	if err != nil {
		t.Fatal(err)
	}
	again, created, err := st.RegisterDevice(ctx, params("renamed", "key-a"))
	if err != nil {
		t.Fatal(err)
	}
	if created {
		t.Fatal("second registration with the same key must not create a device")
	}
	if again.ID != first.ID || again.VirtualIP != first.VirtualIP || again.Name != "laptop" {
		t.Fatalf("got %+v, want the original %+v", again, first)
	}
}

func TestNameTaken(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	if _, _, err := st.RegisterDevice(ctx, params("laptop", "key-a")); err != nil {
		t.Fatal(err)
	}
	_, _, err := st.RegisterDevice(ctx, params("laptop", "key-b"))
	if !errors.Is(err, ErrNameTaken) {
		t.Fatalf("err = %v, want ErrNameTaken", err)
	}
	// The failed attempt must not have consumed an address.
	c, _, err := st.RegisterDevice(ctx, params("server", "key-c"))
	if err != nil {
		t.Fatal(err)
	}
	if c.VirtualIP != netip.MustParseAddr("100.64.0.2") {
		t.Fatalf("ip = %v, want 100.64.0.2", c.VirtualIP)
	}
}

func TestUnknownNetwork(t *testing.T) {
	st := newTestStore(t)
	p := params("laptop", "key-a")
	p.Network = "nope"
	if _, _, err := st.RegisterDevice(context.Background(), p); !errors.Is(err, ErrNetworkNotFound) {
		t.Fatalf("err = %v, want ErrNetworkNotFound", err)
	}
}

func TestConcurrentRegistrationsGetUniqueIPs(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	const n = 25
	var wg sync.WaitGroup
	ips := make(chan netip.Addr, n)
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			d, _, err := st.RegisterDevice(ctx, params(fmt.Sprintf("dev-%d", i), fmt.Sprintf("key-%d", i)))
			if err != nil {
				errs <- err
				return
			}
			ips <- d.VirtualIP
		}(i)
	}
	wg.Wait()
	close(ips)
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent register failed: %v", err)
	}
	seen := map[netip.Addr]bool{}
	for ip := range ips {
		if seen[ip] {
			t.Fatalf("duplicate ip %v", ip)
		}
		seen[ip] = true
	}
	if len(seen) != n {
		t.Fatalf("got %d unique ips, want %d", len(seen), n)
	}
}

func TestListDevicesOrdered(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	for i, name := range []string{"a", "b", "c"} {
		if _, _, err := st.RegisterDevice(ctx, params(name, fmt.Sprintf("key-%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	list, err := st.ListDevices(ctx, "default")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 || list[0].Name != "a" || list[2].Name != "c" {
		t.Fatalf("unexpected list: %+v", list)
	}
	empty, err := st.ListDevices(ctx, "other")
	if err != nil || len(empty) != 0 {
		t.Fatalf("other network: %v, %v", empty, err)
	}
}

func TestDeviceByPublicKey(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	want, _, err := st.RegisterDevice(ctx, params("laptop", "key-a"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.DeviceByPublicKey(ctx, "key-a")
	if err != nil || got.ID != want.ID || got.VirtualIP != want.VirtualIP {
		t.Fatalf("got %+v, err %v", got, err)
	}
	if _, err := st.DeviceByPublicKey(ctx, "unknown"); !errors.Is(err, ErrDeviceNotFound) {
		t.Fatalf("err = %v, want ErrDeviceNotFound", err)
	}
}
