// Command pqcm-censorprobe measures censorship by a Fabric ordering service (PQC-Manfacturing, RQ1).
//
// It signs N normal transactions with an existing client identity, every k-th carrying a marker,
// broadcasts them one at a time, records each Broadcast response, and follows the channel with
// Deliver to record which transactions were ordered, in which block and how long after submission.
// Orderers check only the creator's signature against the channel's Writers policy, so the
// transactions need no endorsement and no peer or chaincode is involved.
//
// -broadcast takes one orderer or a comma-separated list. With a list, every transaction goes to every listed
// orderer, as the Fabric gateway submits to a BFT ordering service (internal/pkg/gateway/submit.go, submitBFT);
// the record keeps each orderer's status, and the transaction's status is SUCCESS once a quorum acknowledged.
//
// Build inside the Fabric v3.1.4 tree (vendored dependencies), see ../PLAN.md:
//
//	cp -r censorprobe ~/fabric-v3.1.4/cmd/pqcm-censorprobe
//	GOTOOLCHAIN=go1.27.4 GOFLAGS=-mod=vendor CGO_ENABLED=0 go build -o pqcm-censorprobe ./cmd/pqcm-censorprobe
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/msp"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	"github.com/hyperledger/fabric/protoutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
)

type signer struct {
	key      *ecdsa.PrivateKey
	identity []byte
}

func loadSigner(mspDir, mspID string) (*signer, error) {
	certs, _ := filepath.Glob(filepath.Join(mspDir, "signcerts", "*.pem"))
	keys, _ := filepath.Glob(filepath.Join(mspDir, "keystore", "*"))
	if len(certs) != 1 || len(keys) != 1 {
		return nil, fmt.Errorf("want one signcert and one key in %s, found %d and %d", mspDir, len(certs), len(keys))
	}
	certPEM, err := os.ReadFile(certs[0])
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keys[0])
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(keyPEM)
	if b == nil {
		return nil, fmt.Errorf("no PEM key in %s", keys[0])
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key in %s is not ECDSA", keys[0])
	}
	id, err := proto.Marshal(&msp.SerializedIdentity{Mspid: mspID, IdBytes: certPEM})
	if err != nil {
		return nil, err
	}
	return &signer{ek, id}, nil
}

func (s *signer) Serialize() ([]byte, error) { return s.identity, nil }

// Sign: ECDSA over SHA-256 with low-S, as Fabric's MSP requires.
func (s *signer) Sign(msg []byte) ([]byte, error) {
	d := sha256.Sum256(msg)
	r, ss, err := ecdsa.Sign(rand.Reader, s.key, d[:])
	if err != nil {
		return nil, err
	}
	n := elliptic.P256().Params().N
	if ss.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
		ss.Sub(n, ss)
	}
	return asn1.Marshal(struct{ R, S *big.Int }{r, ss})
}

func normalTx(s *signer, channel string, data []byte) (*common.Envelope, string, error) {
	nonce, err := protoutil.CreateNonce()
	if err != nil {
		return nil, "", err
	}
	txID := protoutil.ComputeTxID(nonce, s.identity)
	ch := protoutil.MakeChannelHeader(common.HeaderType_ENDORSER_TRANSACTION, 0, channel, 0)
	ch.TxId = txID
	payload, err := proto.Marshal(&common.Payload{
		Header: protoutil.MakePayloadHeader(ch, protoutil.MakeSignatureHeader(s.identity, nonce)),
		Data:   data,
	})
	if err != nil {
		return nil, "", err
	}
	sig, err := s.Sign(payload)
	if err != nil {
		return nil, "", err
	}
	return &common.Envelope{Payload: payload, Signature: sig}, txID, nil
}

func dial(addr, ca, serverName string) (*grpc.ClientConn, error) {
	pemCA, err := os.ReadFile(ca)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemCA) {
		return nil, fmt.Errorf("no certificate in %s", ca)
	}
	return grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(
		&tls.Config{RootCAs: pool, ServerName: serverName, MinVersion: tls.VersionTLS12})))
}

type record struct {
	Index     int     `json:"index"`
	TxID      string  `json:"txid"`
	Marked    bool    `json:"marked"`
	Status    string  `json:"broadcast_status"`
	Info      string  `json:"broadcast_info"`
	AckMs     float64 `json:"ack_ms"`
	Ordered   bool    `json:"ordered"`
	Block     uint64  `json:"block,omitempty"`
	OrderedMs float64 `json:"ordered_ms,omitempty"`
	sent      time.Time
}

func main() {
	broadcast := flag.String("broadcast", "", "orderer host:port to broadcast to")
	deliver := flag.String("deliver", "", "orderer host:port to read blocks from (default: -broadcast)")
	ca := flag.String("ca", "", "orderer TLS CA certificate")
	mspDir := flag.String("msp", "", "client MSP directory (signcerts, keystore)")
	mspID := flag.String("mspid", "", "client MSP ID")
	channel := flag.String("channel", "censorchan", "channel")
	n := flag.Int("n", 200, "transactions")
	every := flag.Int("every", 4, "every k-th transaction carries the marker")
	marker := flag.String("marker", "PQCM-CENSOR-ME", "marker bytes")
	gap := flag.Duration("gap", 20*time.Millisecond, "pause between submissions")
	wait := flag.Duration("wait", 15*time.Second, "how long to keep reading blocks after the last submission")
	phase := flag.String("phase", "", "label stored in the output")
	out := flag.String("out", "", "JSON output file")
	flag.Parse()
	if *deliver == "" {
		*deliver = *broadcast
	}
	fail := func(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
	host := func(a string) string { h, _, _ := splitHostPort(a); return h }

	s, err := loadSigner(*mspDir, *mspID)
	if err != nil {
		fail(err)
	}
	targets := strings.Split(*broadcast, ",")
	bconns := make([]*grpc.ClientConn, len(targets))
	for i, t := range targets {
		if bconns[i], err = dial(t, *ca, host(t)); err != nil {
			fail(err)
		}
	}
	if *deliver == *broadcast {
		*deliver = targets[0]
	}
	dconn, err := dial(*deliver, *ca, host(*deliver))
	if err != nil {
		fail(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Follow the chain from its current end before submitting anything.
	seek, err := protoutil.CreateSignedEnvelope(common.HeaderType_DELIVER_SEEK_INFO, *channel, s, &ab.SeekInfo{
		Start:    &ab.SeekPosition{Type: &ab.SeekPosition_Newest{Newest: &ab.SeekNewest{}}},
		Stop:     &ab.SeekPosition{Type: &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: math.MaxUint64}}},
		Behavior: ab.SeekInfo_BLOCK_UNTIL_READY,
	}, 0, 0)
	if err != nil {
		fail(err)
	}
	dstream, err := ab.NewAtomicBroadcastClient(dconn).Deliver(ctx)
	if err != nil {
		fail(err)
	}
	if err := dstream.Send(seek); err != nil {
		fail(err)
	}
	var mu sync.Mutex
	seen := map[string]struct {
		block uint64
		at    time.Time
	}{}
	blocks := 0
	go func() {
		for {
			resp, err := dstream.Recv()
			if err != nil {
				return
			}
			b := resp.GetBlock()
			if b == nil {
				continue
			}
			now := time.Now()
			mu.Lock()
			blocks++
			for _, d := range b.Data.Data {
				env, err := protoutil.GetEnvelopeFromBlock(d)
				if err != nil {
					continue
				}
				p, err := protoutil.UnmarshalPayload(env.Payload)
				if err != nil || p.Header == nil {
					continue
				}
				ch, err := protoutil.UnmarshalChannelHeader(p.Header.ChannelHeader)
				if err != nil {
					continue
				}
				seen[ch.TxId] = struct {
					block uint64
					at    time.Time
				}{b.Header.Number, now}
			}
			mu.Unlock()
		}
	}()
	time.Sleep(time.Second) // let the Deliver stream reach the end of the chain

	bstreams := make([]ab.AtomicBroadcast_BroadcastClient, len(targets))
	for i, c := range bconns {
		if bstreams[i], err = ab.NewAtomicBroadcastClient(c).Broadcast(ctx); err != nil {
			fail(err)
		}
	}
	quorum := len(targets) // one orderer: its own answer; 3f+1 orderers: 2f+1, as the gateway's computeBFTQuorum
	if f := (len(targets) - 1) / 3; len(targets) > 1 {
		quorum = int(math.Ceil((float64(len(targets)) + float64(f) + 1) / 2))
	}
	recs := make([]*record, 0, *n)
	start := time.Now()
	for i := 0; i < *n; i++ {
		marked := *every > 0 && i%*every == 0
		data := fmt.Sprintf("pqcm-censorprobe phase=%s i=%d", *phase, i)
		if marked {
			data += " " + *marker
		}
		env, txID, err := normalTx(s, *channel, []byte(data))
		if err != nil {
			fail(err)
		}
		r := &record{Index: i, TxID: txID, Marked: marked, sent: time.Now()}
		acks := make([]string, len(targets))
		var wg sync.WaitGroup
		for j := range bstreams {
			wg.Add(1)
			go func(j int) {
				defer wg.Done()
				if err := bstreams[j].Send(env); err != nil {
					acks[j] = "SEND_ERROR: " + err.Error()
					return
				}
				resp, err := bstreams[j].Recv()
				if err != nil {
					acks[j] = "RECV_ERROR: " + err.Error()
					return
				}
				acks[j] = resp.Status.String()
				if resp.Info != "" {
					acks[j] += ": " + resp.Info
				}
			}(j)
		}
		wg.Wait()
		ok := 0
		for _, a := range acks {
			if a == "SUCCESS" {
				ok++
			}
		}
		r.Status = "SUCCESS"
		if ok < quorum {
			r.Status = "NO_QUORUM"
		}
		if len(targets) == 1 {
			r.Status, r.Info = strings.SplitN(acks[0], ": ", 2)[0], acks[0]
		} else {
			r.Info = strings.Join(acks, " | ")
		}
		r.AckMs = float64(time.Since(r.sent).Microseconds()) / 1000
		recs = append(recs, r)
		time.Sleep(*gap)
	}
	deadline := time.Now().Add(*wait)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := true
		for _, r := range recs {
			if _, ok := seen[r.TxID]; !ok {
				done = false
				break
			}
		}
		mu.Unlock()
		if done {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	mu.Lock()
	summary := map[string]map[string]int{"marked": {}, "unmarked": {}}
	for _, r := range recs {
		if s, ok := seen[r.TxID]; ok {
			r.Ordered, r.Block = true, s.block
			r.OrderedMs = float64(s.at.Sub(r.sent).Microseconds()) / 1000
		}
		k := "unmarked"
		if r.Marked {
			k = "marked"
		}
		summary[k]["submitted"]++
		summary[k]["ack_"+r.Status]++
		if r.Ordered {
			summary[k]["ordered"]++
		}
	}
	nblocks := blocks
	mu.Unlock()
	res := map[string]any{
		"phase": *phase, "channel": *channel, "broadcast_to": *broadcast, "deliver_from": *deliver,
		"client_msp": *mspID, "n": *n, "every": *every, "marker": *marker, "gap_ms": gap.Milliseconds(),
		"wait_s": wait.Seconds(), "started": start.Format(time.RFC3339), "blocks_seen": nblocks,
		"summary": summary, "transactions": recs,
		"note": "A BroadcastResponse carries only a status and an info string; it has no signature field.",
	}
	b, _ := json.MarshalIndent(res, "", " ")
	if *out != "" {
		if err := os.WriteFile(*out, b, 0o644); err != nil {
			fail(err)
		}
	}
	fmt.Printf("%s: marked %v, unmarked %v, blocks %d\n", *phase, summary["marked"], summary["unmarked"], nblocks)
}

func splitHostPort(a string) (string, string, error) {
	for i := len(a) - 1; i >= 0; i-- {
		if a[i] == ':' {
			return a[:i], a[i+1:], nil
		}
	}
	return a, "", nil
}
