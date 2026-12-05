// Command tlsgroup reports which TLS 1.3 key exchange a server selects for a Go client, the
// remedy P1 proposes for Fabric's classical client hop (RQ1, Option B). For each target it
// handshakes twice: with Go's default key-exchange preferences (hybrid ML-KEM offered first), and,
// as a control, offering only x25519 like the measured Node 18 / OpenSSL 3.0 SDK. Handshake only;
// no request is sent. Prints JSON.
//
//	tlsgroup NAME=HOST:PORT=SERVERNAME=CAFILE ...
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"time"
)

type result struct {
	Target      string `json:"target"`
	Address     string `json:"address"`
	ClientOffer string `json:"client_offer"`
	Version     string `json:"tls_version,omitempty"`
	Cipher      string `json:"cipher_suite,omitempty"`
	Group       string `json:"selected_group,omitempty"`
	HelloRetry  bool   `json:"hello_retry_request"`
	Verified    bool   `json:"certificate_verified"`
	Error       string `json:"error,omitempty"`
}

func handshake(name, addr, serverName string, pool *x509.CertPool, offer string, curves []tls.CurveID) result {
	r := result{Target: name, Address: addr, ClientOffer: offer}
	cfg := &tls.Config{ServerName: serverName, RootCAs: pool, MinVersion: tls.VersionTLS13, CurvePreferences: curves,
		NextProtos: []string{"h2"}}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	defer conn.Close()
	st := conn.ConnectionState()
	r.Version, r.Cipher = tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite)
	r.Group, r.HelloRetry, r.Verified = st.CurveID.String(), st.HelloRetryRequest, len(st.VerifiedChains) > 0
	return r
}

func main() {
	out := map[string]any{"go": runtime.Version(), "time": time.Now().Format(time.RFC3339), "handshakes": []result{}}
	var rs []result
	for _, arg := range os.Args[1:] {
		p := strings.SplitN(arg, "=", 4)
		if len(p) != 4 {
			fmt.Fprintln(os.Stderr, "want NAME=HOST:PORT=SERVERNAME=CAFILE, got", arg)
			os.Exit(2)
		}
		pem, err := os.ReadFile(p[3])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		rs = append(rs, handshake(p[0], p[1], p[2], pool, "go-default", nil),
			handshake(p[0], p[1], p[2], pool, "x25519-only", []tls.CurveID{tls.X25519}))
	}
	out["handshakes"] = rs
	b, _ := json.MarshalIndent(out, "", " ")
	fmt.Println(string(b))
}
