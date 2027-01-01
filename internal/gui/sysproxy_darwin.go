//go:build darwin

package gui

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	macNetworkSetupQueryTimeout = 3 * time.Second
	macNetworkSetupApplyTimeout = 5 * time.Second
)

var (
	sysProxyMu       sync.Mutex
	macProxyServices []string
)

func runNetworkSetupOutput(timeout time.Duration, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, "networksetup", args...).Output()
}

func runNetworkSetup(timeout time.Duration, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, "networksetup", args...).Run()
}

func activeMacNetworkServices() []string {
	out, err := runNetworkSetupOutput(macNetworkSetupQueryTimeout, "-listallnetworkservices")
	if err != nil {
		return []string{"Wi-Fi"}
	}
	var active, fallback []string
	for _, raw := range strings.Split(string(out), "\n") {
		svc := strings.TrimSpace(raw)
		if svc == "" || strings.HasPrefix(svc, "An asterisk") || strings.HasPrefix(svc, "*") {
			continue
		}
		lower := strings.ToLower(svc)
		if strings.Contains(lower, "wi-fi") || strings.Contains(lower, "ethernet") || strings.Contains(lower, "lan") || strings.Contains(lower, "thunderbolt") {
			fallback = append(fallback, svc)
		}
		info, ierr := runNetworkSetupOutput(macNetworkSetupQueryTimeout, "-getinfo", svc)
		if ierr == nil {
			txt := string(info)
			if strings.Contains(txt, "IP address:") && !strings.Contains(txt, "IP address: none") {
				active = append(active, svc)
			}
		}
	}
	if len(active) > 0 {
		return active
	}
	if len(fallback) > 0 {
		return fallback
	}
	return []string{"Wi-Fi"}
}

func enableSystemProxy(host string, port int) error {
	sysProxyMu.Lock()
	defer sysProxyMu.Unlock()

	services := activeMacNetworkServices()
	p := strconv.Itoa(port)
	var applied []string
	var lastErr error
	for _, svc := range services {
		cmds := [][]string{
			{"-setwebproxy", svc, host, p},
			{"-setsecurewebproxy", svc, host, p},
			{"-setsocksfirewallproxy", svc, host, p},
			{"-setproxybypassdomains", svc, "localhost", "127.0.0.1", "::1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "*.local"},
			{"-setwebproxystate", svc, "on"},
			{"-setsecurewebproxystate", svc, "on"},
			{"-setsocksfirewallproxystate", svc, "on"},
		}
		ok := true
		for _, args := range cmds {
			if err := runNetworkSetup(macNetworkSetupApplyTimeout, args...); err != nil {
				lastErr = err
				ok = false
				break
			}
		}
		if ok {
			applied = append(applied, svc)
		}
	}
	if len(applied) == 0 {
		if lastErr != nil {
			return fmt.Errorf("networksetup failed: %w", lastErr)
		}
		return fmt.Errorf("no active macOS network service found")
	}
	macProxyServices = applied
	return nil
}

func disableSystemProxy() error {
	sysProxyMu.Lock()
	services := append([]string(nil), macProxyServices...)
	macProxyServices = nil
	sysProxyMu.Unlock()

	if len(services) == 0 {
		services = activeMacNetworkServices()
	}
	var lastErr error
	for _, svc := range services {
		for _, flag := range []string{"-setwebproxystate", "-setsecurewebproxystate", "-setsocksfirewallproxystate"} {
			if err := runNetworkSetup(macNetworkSetupApplyTimeout, flag, svc, "off"); err != nil {
				lastErr = err
			}
		}
	}
	return lastErr
}

func systemProxyPlatformNote() string {
	return "macOS networksetup (HTTP + HTTPS + SOCKS5)"
}

func openSystemURL(rawURL string) error {
	return exec.Command("open", rawURL).Start()
}
