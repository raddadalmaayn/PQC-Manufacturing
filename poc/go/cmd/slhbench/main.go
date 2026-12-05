// Command slhbench measures candidate archive-root signatures for RQ3:
// SLH-DSA (FIPS 205, hash-based, via Cloudflare CIRCL) against ML-DSA-87
// (FIPS 204, Go standard library) and Ed25519. An archive root signs rarely
// (one checkpoint per renewal epoch), so signature size, verification time
// and the security assumption matter more than signing time.
//
// Prints JSON: one row per algorithm with key/signature sizes and median
// keygen/sign/verify times. Usage: slhbench [-quick]
package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
)

type row struct {
	Alg        string  `json:"alg"`
	Assumption string  `json:"assumption"`
	PubBytes   int     `json:"pub_bytes"`
	SigBytes   int     `json:"sig_bytes"`
	KeygenMs   float64 `json:"keygen_median_ms"`
	SignMs     float64 `json:"sign_median_ms"`
	VerifyMs   float64 `json:"verify_median_ms"`
	NSign      int     `json:"n_sign"`
	NVerify    int     `json:"n_verify"`
}

func med(n int, f func()) float64 {
	xs := make([]float64, n)
	for i := range xs {
		t := time.Now()
		f()
		xs[i] = float64(time.Since(t).Nanoseconds()) / 1e6
	}
	sort.Float64s(xs)
	return xs[n/2]
}

func main() {
	quick := len(os.Args) > 1 && os.Args[1] == "-quick"
	msg := make([]byte, 128) // a checkpoint body is ~100 B
	ctx := []byte("pqcm/archive-root/v1")
	rows := []row{}

	_, edk, _ := ed25519.GenerateKey(nil)
	edsig := ed25519.Sign(edk, msg)
	rows = append(rows, row{"Ed25519", "elliptic curve (not quantum-safe)", 32, len(edsig),
		med(50, func() { ed25519.GenerateKey(nil) }), med(500, func() { ed25519.Sign(edk, msg) }),
		med(500, func() { ed25519.Verify(edk.Public().(ed25519.PublicKey), msg, edsig) }), 500, 500})

	mk, _ := mldsa.GenerateKey(mldsa.MLDSA87())
	o := &mldsa.Options{Context: string(ctx)}
	msig, _ := mk.Sign(nil, msg, o)
	rows = append(rows, row{"ML-DSA-87", "module lattices", len(mk.PublicKey().Bytes()), len(msig),
		med(50, func() { mldsa.GenerateKey(mldsa.MLDSA87()) }), med(500, func() { mk.Sign(nil, msg, o) }),
		med(500, func() { mldsa.Verify(mk.PublicKey(), msg, msig, o) }), 500, 500})

	ids := []slhdsa.ID{slhdsa.SHA2_128s, slhdsa.SHA2_128f, slhdsa.SHAKE_128s, slhdsa.SHAKE_128f,
		slhdsa.SHA2_192s, slhdsa.SHA2_256s, slhdsa.SHA2_256f}
	for _, id := range ids {
		pub, priv, err := slhdsa.GenerateKey(rand.Reader, id)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		m := slhdsa.NewMessage(msg)
		sig, err := slhdsa.SignRandomized(&priv, rand.Reader, m, ctx)
		if err != nil || !slhdsa.Verify(&pub, m, sig, ctx) {
			fmt.Fprintln(os.Stderr, "slh-dsa self-check failed", id)
			os.Exit(2)
		}
		pb, _ := pub.MarshalBinary()
		nk, ns, nv := 3, 5, 50
		if quick {
			nk, ns, nv = 1, 1, 5
		}
		if id == slhdsa.SHA2_128f || id == slhdsa.SHAKE_128f || id == slhdsa.SHA2_256f {
			ns = ns * 4
		}
		rows = append(rows, row{id.String(), "hash functions only", len(pb), len(sig),
			med(nk, func() { slhdsa.GenerateKey(rand.Reader, id) }),
			med(ns, func() { slhdsa.SignRandomized(&priv, rand.Reader, m, ctx) }),
			med(nv, func() { slhdsa.Verify(&pub, m, sig, ctx) }), ns, nv})
	}
	b, _ := json.MarshalIndent(rows, "", " ")
	fmt.Println(string(b))
}
