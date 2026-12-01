// Command cloudmesh boots the four sibling services of the Cloud CI/CD & IAM
// control plane benchmark deployment on loopback listeners: control-api,
// oidc-idp, runner-hub and registry-edge. It announces the resolved
// topology as a single JSON line on stdout and shuts down cleanly on
// SIGINT/SIGTERM.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"cloudmesh/internal/control"
	"cloudmesh/internal/mesh"
	"cloudmesh/internal/oidc"
	"cloudmesh/internal/registry"
	"cloudmesh/internal/runner"
)

type serviceSpec struct {
	name string
	addr string
}

func main() {
	defaultMode := os.Getenv("CLOUDMESH_MODE")
	if defaultMode == "" {
		defaultMode = string(mesh.ModeVulnerable)
	}
	modeFlag := flag.String("mode", defaultMode, "deployment posture: vulnerable, hardened, twin-d1..twin-d4")
	controlAddr := flag.String("control-addr", "127.0.0.1:0", "control-api loopback listen address")
	oidcAddr := flag.String("oidc-addr", "127.0.0.1:0", "oidc-idp loopback listen address")
	runnerAddr := flag.String("runner-addr", "127.0.0.1:0", "runner-hub loopback listen address")
	registryAddr := flag.String("registry-addr", "127.0.0.1:0", "registry-edge loopback listen address")
	flag.Parse()

	mode, err := mesh.ParseMode(*modeFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	platform, err := mesh.NewSeededPlatform(mode)
	if err != nil {
		log.Fatalf("cloudmesh: seed platform: %v", err)
	}

	services := map[string]*http.ServeMux{
		"control":  control.New(platform, mode).Routes(),
		"oidc":     oidc.New(platform, mode).Routes(),
		"runner":   runner.New(platform, mode).Routes(),
		"registry": registry.New(platform, mode).Routes(),
	}
	order := []serviceSpec{
		{"control", *controlAddr},
		{"oidc", *oidcAddr},
		{"runner", *runnerAddr},
		{"registry", *registryAddr},
	}

	type bound struct {
		name     string
		listener net.Listener
		server   *http.Server
	}
	boundServices := make([]*bound, 0, len(order))
	resolved := map[string]string{}
	for _, spec := range order {
		listener, err := net.Listen("tcp", spec.addr)
		if err != nil {
			log.Fatalf("cloudmesh: listen %s (%s): %v", spec.name, spec.addr, err)
		}
		resolved[spec.name] = listener.Addr().String()
		boundServices = append(boundServices, &bound{
			name:     spec.name,
			listener: listener,
			server:   &http.Server{Handler: services[spec.name]},
		})
	}

	errCh := make(chan error, len(boundServices))
	for _, svc := range boundServices {
		go func(svc *bound) { errCh <- svc.server.Serve(svc.listener) }(svc)
	}

	// One stdout line announces the resolved topology; everything else is
	// written to stderr so orchestrators can parse stdout safely.
	if err := json.NewEncoder(os.Stdout).Encode(map[string]any{
		"ready":    true,
		"mode":     string(mode),
		"pid":      os.Getpid(),
		"services": resolved,
	}); err != nil {
		log.Fatalf("cloudmesh: announce topology: %v", err)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		fmt.Fprintf(os.Stderr, "cloudmesh: received %s, shutting down\n", sig)
	case err := <-errCh:
		fmt.Fprintf(os.Stderr, "cloudmesh: service exited early: %v\n", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for _, svc := range boundServices {
		wg.Add(1)
		go func(svc *bound) {
			defer wg.Done()
			_ = svc.server.Shutdown(ctx)
		}(svc)
	}
	wg.Wait()
}
