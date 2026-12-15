// Package version holds build information shared by all TRUSS binaries.
package version

// Version and Commit can be overridden at build time:
//
//	go build -ldflags "-X truss/internal/version.Version=1.2.3 -X truss/internal/version.Commit=abc1234"
var (
	Version = "0.1.0-dev"
	Commit  = "none"
)

// String returns a human-readable version line.
func String() string {
	return Version + " (" + Commit + ")"
}
