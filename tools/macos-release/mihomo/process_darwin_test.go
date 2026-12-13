package process

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestLibprocSocketOwnership(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ network, address, source string }{
		{"tcp4", "127.0.0.1:0", "127.0.0.1"},
		{"tcp6", "[::1]:0", "::1"},
		{"udp4", "127.0.0.1:0", "127.0.0.1"},
		{"udp6", "[::1]:0", "::1"},
		{"udp4", "0.0.0.0:0", "127.0.0.1"},
		{"udp6", "[::]:0", "::1"},
	} {
		t.Run(test.network+"/"+test.source+"/"+test.address, func(t *testing.T) {
			network, address := test.network, test.address
			var local net.Addr
			if network[:3] == TCP {
				listener, err := net.Listen(network, address)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				conn, err := net.Dial(network, listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				local = conn.LocalAddr()
			} else {
				conn, err := net.ListenPacket(network, address)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				local = conn.LocalAddr()
			}
			endpoint := netip.MustParseAddrPort(local.String())
			var workers sync.WaitGroup
			for i := 0; i < 8; i++ {
				workers.Add(1)
				go func() {
					defer workers.Done()
					_, path, err := findProcessName(network[:3], netip.MustParseAddr(test.source), int(endpoint.Port()))
					if err != nil || path != executable {
						t.Errorf("owner = %q, %v; want %q", path, err, executable)
					}
				}()
			}
			workers.Wait()
			if !endpoint.Addr().IsUnspecified() {
				if _, path, err := findProcessName(network[:3], netip.MustParseAddr("192.0.2.9"), int(endpoint.Port())); err == nil || path != "" {
					t.Fatalf("unrelated source address matched %q", path)
				}
			}
		})
	}
}
