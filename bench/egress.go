package bench

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/veypi/vbox"
)

const (
	egressTargetEnv = "VBOX_BENCH_TARGET"
	egressRoundsEnv = "VBOX_BENCH_ROUNDS"
	egressExpectEnv = "VBOX_BENCH_EXPECT"
)

var egressPayload = bytes.Repeat([]byte("vbox egress payload: 0123456789abcdef\n"), 24000)

type egressConfig struct {
	name         string
	mode         string
	host         string
	rounds       int
	upstream     bool
	denied       bool
	benchTime    string
	noConnection bool
}

func egressCases() []Case {
	configs := []egressConfig{
		{name: "launch_endpoint", mode: "noop", benchTime: "10x", noConnection: true},
		{name: "http_connect_x8", mode: "http-connect", host: "127.0.0.1", rounds: 8, benchTime: "3x"},
		{name: "http_absolute_x8", mode: "http-absolute", host: "127.0.0.1", rounds: 8, benchTime: "3x"},
		{name: "socks_connect_x8", mode: "socks-connect", host: "127.0.0.1", rounds: 8, benchTime: "3x"},
		{name: "http_connect_upstream_x8", mode: "http-connect", host: "127.0.0.1", rounds: 8, upstream: true, benchTime: "3x"},
		{name: "dns_localhost_connect", mode: "http-connect", host: "localhost", rounds: 2, benchTime: "5x"},
		{name: "http_connect_denied", mode: "http-connect", host: "127.0.0.1", rounds: 1, denied: true, benchTime: "5x"},
	}
	cases := make([]Case, len(configs))
	for i, config := range configs {
		cases[i] = Case{
			Group: "egress", Name: config.name, Noise: Noisy, Requires: []string{"darwin-seatbelt", "loopback"},
			BenchTime: config.benchTime, Fn: egressBenchmark(config),
		}
	}
	return cases
}

type egressFixture struct {
	echoAddress string
	httpAddress string
	upstream    string
	echo        net.Listener
	http        net.Listener
	httpServer  *http.Server
	upstreamLn  net.Listener
}

func newEgressFixture(b *testing.B, withUpstream bool) *egressFixture {
	b.Helper()
	fixture := &egressFixture{}
	var err error
	fixture.echo, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Skipf("loopback echo unavailable: %v", err)
	}
	fixture.echoAddress = fixture.echo.Addr().String()
	go serveEcho(fixture.echo)
	fixture.http, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	fixture.httpAddress = fixture.http.Addr().String()
	fixture.httpServer = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(egressPayload)
	})}
	go func() { _ = fixture.httpServer.Serve(fixture.http) }()
	if withUpstream {
		fixture.upstreamLn, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}
		fixture.upstream = "http://" + fixture.upstreamLn.Addr().String()
		go serveHTTPUpstream(fixture.upstreamLn)
	}
	return fixture
}

func (f *egressFixture) close() {
	_ = f.echo.Close()
	_ = f.httpServer.Close()
	if f.upstreamLn != nil {
		_ = f.upstreamLn.Close()
	}
}

func egressBenchmark(config egressConfig) func(*testing.B) {
	return func(b *testing.B) {
		if runtime.GOOS != "darwin" {
			b.Skip("egress proxy benchmark currently requires darwin Seatbelt")
		}
		fixture := newEgressFixture(b, config.upstream)
		defer fixture.close()
		root := b.TempDir()
		policy := isolatedPolicy(b, root, 10, false)
		policy.Net = vbox.NetRuleSet{Default: false, UpstreamProxy: fixture.upstream}
		target := ""
		if !config.noConnection {
			_, port, err := net.SplitHostPort(fixture.echoAddress)
			if err != nil {
				b.Fatal(err)
			}
			if config.mode == "http-absolute" {
				_, port, err = net.SplitHostPort(fixture.httpAddress)
				if err != nil {
					b.Fatal(err)
				}
			}
			target = net.JoinHostPort(config.host, port)
			if !config.denied {
				policy.Net.Rules = []vbox.NetRule{{HostPort: target, Allow: true}}
			}
		}
		manager := newIsolatedManager(b, root)
		defer closeManager(b, manager)
		options := processOptions(root, policy, true, config.mode, true)
		options.Env = append(options.Env,
			egressTargetEnv+"="+target,
			egressRoundsEnv+"="+strconv.Itoa(max(config.rounds, 1)),
		)
		if config.denied {
			options.Env = append(options.Env, egressExpectEnv+"=denied")
		}
		run := func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			code, err := manager.RunProcess(ctx, options, nil, nil, nil)
			skipWithoutBackend(b, err)
			if err != nil {
				b.Fatalf("egress: %v", err)
			}
			if code != 0 {
				b.Fatalf("egress helper exit=%d", code)
			}
		}
		run()
		if !config.noConnection && !config.denied {
			b.SetBytes(int64(len(egressPayload) * config.rounds))
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			run()
		}
	}
}

func serveEcho(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			_, _ = io.Copy(conn, conn)
			_ = conn.Close()
		}()
	}
}

func serveHTTPUpstream(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			reader := bufio.NewReader(conn)
			request, err := http.ReadRequest(reader)
			if err != nil || request.Method != http.MethodConnect {
				_ = conn.Close()
				return
			}
			address := request.Host
			if address == "" {
				address = request.URL.Host
			}
			target, err := net.DialTimeout("tcp", address, 5*time.Second)
			if err != nil {
				_ = conn.Close()
				return
			}
			if _, err := fmt.Fprint(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				_ = conn.Close()
				_ = target.Close()
				return
			}
			go func() {
				_, _ = io.Copy(target, reader)
				_ = target.Close()
			}()
			_, _ = io.Copy(conn, target)
			_ = conn.Close()
			_ = target.Close()
		}()
	}
}

func runEgressHelper(mode string) error {
	rounds, err := strconv.Atoi(os.Getenv(egressRoundsEnv))
	if err != nil || rounds < 1 {
		return fmt.Errorf("invalid rounds")
	}
	target := os.Getenv(egressTargetEnv)
	for i := 0; i < rounds; i++ {
		switch mode {
		case "http-connect":
			err = httpConnectOnce(target)
		case "http-absolute":
			err = httpAbsoluteOnce(target)
		case "socks-connect":
			err = socksConnectOnce(target)
		default:
			return fmt.Errorf("unknown egress helper mode")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func httpConnectOnce(target string) error {
	proxy, err := url.Parse(os.Getenv("HTTPS_PROXY"))
	if err != nil || proxy.Host == "" {
		return fmt.Errorf("invalid HTTP proxy")
	}
	conn, err := net.DialTimeout("tcp", proxy.Host, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	password, _ := proxy.User.Password()
	auth := base64.StdEncoding.EncodeToString([]byte(proxy.User.Username() + ":" + password))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, auth); err != nil {
		return err
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		return fmt.Errorf("CONNECT status=%d", response.StatusCode)
	}
	if err := writeAndReadEcho(conn, reader); err != nil {
		return err
	}
	return nil
}

func httpAbsoluteOnce(target string) error {
	proxy, err := url.Parse(os.Getenv("HTTP_PROXY"))
	if err != nil || proxy.Host == "" {
		return fmt.Errorf("invalid HTTP proxy")
	}
	transport := &http.Transport{
		Proxy:             func(*http.Request) (*url.URL, error) { return proxy, nil },
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequest(http.MethodGet, "http://"+target+"/", nil)
	if err != nil {
		return err
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("absolute-form status=%d", response.StatusCode)
	}
	got, err := io.ReadAll(response.Body)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, egressPayload) {
		return fmt.Errorf("absolute-form payload mismatch")
	}
	return nil
}

func socksConnectOnce(target string) error {
	proxy, err := url.Parse(os.Getenv("ALL_PROXY"))
	if err != nil || proxy.Host == "" {
		return fmt.Errorf("invalid SOCKS proxy")
	}
	conn, err := net.DialTimeout("tcp", proxy.Host, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		return err
	}
	var selection [2]byte
	if _, err := io.ReadFull(conn, selection[:]); err != nil || selection != [2]byte{0x05, 0x02} {
		return fmt.Errorf("SOCKS authentication selection failed")
	}
	password, _ := proxy.User.Password()
	username := proxy.User.Username()
	if len(username) > 255 || len(password) > 255 {
		return fmt.Errorf("SOCKS credentials too long")
	}
	auth := []byte{0x01, byte(len(username))}
	auth = append(auth, username...)
	auth = append(auth, byte(len(password)))
	auth = append(auth, password...)
	if _, err := conn.Write(auth); err != nil {
		return err
	}
	var authResult [2]byte
	if _, err := io.ReadFull(conn, authResult[:]); err != nil || authResult[1] != 0 {
		return fmt.Errorf("SOCKS authentication failed")
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid target port")
	}
	request := []byte{0x05, 0x01, 0x00}
	if ip, ipErr := netip.ParseAddr(host); ipErr == nil {
		if ip.Is4() || ip.Is4In6() {
			request = append(request, 0x01)
			value := ip.Unmap().As4()
			request = append(request, value[:]...)
		} else {
			request = append(request, 0x04)
			value := ip.As16()
			request = append(request, value[:]...)
		}
	} else {
		if len(host) > 255 {
			return fmt.Errorf("SOCKS target host too long")
		}
		request = append(request, 0x03, byte(len(host)))
		request = append(request, host...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(port))
	request = append(request, portBytes[:]...)
	if _, err := conn.Write(request); err != nil {
		return err
	}
	var reply [10]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		return fmt.Errorf("SOCKS CONNECT status=%d", reply[1])
	}
	return writeAndReadEcho(conn, conn)
}

func writeAndReadEcho(writer io.Writer, reader io.Reader) error {
	if _, err := writer.Write(egressPayload); err != nil {
		return err
	}
	got := make([]byte, len(egressPayload))
	if _, err := io.ReadFull(reader, got); err != nil {
		return err
	}
	if !bytes.Equal(got, egressPayload) {
		return fmt.Errorf("echo payload mismatch")
	}
	return nil
}
