// Package buildinfo carries build-time metadata injected via -ldflags.
package buildinfo

// Version is set at build time:
//
//	go build -ldflags "-X github.com/Rson9/cert-tool/internal/buildinfo.Version=v1.2.3"
var Version = "dev"
