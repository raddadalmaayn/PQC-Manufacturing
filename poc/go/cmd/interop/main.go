// Command interop checks that Go 1.27's crypto/mldsa (what a Fabric chaincode
// would use) and pyca/cryptography (the Python PoC) agree on every signature
// format the PQ log uses: plain ML-DSA with a FIPS 204 context string, Ed25519
// with a context prefix, and the hybrid Ed25519+ML-DSA composite of sigs.py.
//
//	interop verify vectors.json   verify Python-made vectors, compare with "expect"
//	interop sign out.json         make vectors in Go for Python to verify
//	interop bench                 Go verification times (chaincode cost estimate)
package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

type Vector struct {
	Name   string `json:"name"`
	Alg    string `json:"alg"`
	Pub    string `json:"pub"`
	Msg    string `json:"msg"`
	Ctx    string `json:"ctx"`
	Sig    string `json:"sig"`
	Expect bool   `json:"expect"`
}

var params = map[string]mldsa.Parameters{
	"ML-DSA-44": mldsa.MLDSA44(), "ML-DSA-65": mldsa.MLDSA65(), "ML-DSA-87": mldsa.MLDSA87(),
}

// Same bytes as sigs._composite_msg in Python.
func compositeMsg(alg string, ctx, msg []byte) []byte {
	m := []byte("PQCM-COMPOSITE-v1\x00" + alg + "\x00")
	m = append(m, ctx...)
	m = append(m, 0)
	return append(m, msg...)
}

func verifySingle(alg string, pub, msg, sig, ctx []byte) bool {
	if alg == "Ed25519" {
		if len(pub) != ed25519.PublicKeySize {
			return false
		}
		m := append(append(append([]byte{}, ctx...), 0), msg...)
		return ed25519.Verify(ed25519.PublicKey(pub), m, sig)
	}
	p, ok := params[alg]
	if !ok {
		return false
	}
	pk, err := mldsa.NewPublicKey(p, pub)
	if err != nil {
		return false
	}
	return mldsa.Verify(pk, msg, sig, &mldsa.Options{Context: string(ctx)}) == nil
}

func Verify(alg string, pub, msg, ctx, sig []byte) bool {
	comps := strings.Split(alg, "+")
	if len(comps) == 1 {
		return verifySingle(alg, pub, msg, sig, ctx)
	}
	if len(comps) != 2 || comps[0] != "Ed25519" || len(pub) <= 32 || len(sig) <= 64 {
		return false
	}
	m := compositeMsg(alg, ctx, msg)
	return verifySingle("Ed25519", pub[:32], m, sig[:64], nil) && verifySingle(comps[1], pub[32:], m, sig[64:], nil)
}

type signer struct {
	alg string
	ed  ed25519.PrivateKey
	ml  *mldsa.PrivateKey
}

func newSigner(alg string) signer {
	s := signer{alg: alg}
	for _, c := range strings.Split(alg, "+") {
		if c == "Ed25519" {
			_, s.ed, _ = ed25519.GenerateKey(nil)
		} else {
			s.ml, _ = mldsa.GenerateKey(params[c])
		}
	}
	return s
}

func (s signer) pub() []byte {
	var out []byte
	if s.ed != nil {
		out = append(out, s.ed.Public().(ed25519.PublicKey)...)
	}
	if s.ml != nil {
		out = append(out, s.ml.PublicKey().Bytes()...)
	}
	return out
}

func (s signer) sign(msg, ctx []byte) []byte {
	comps := strings.Split(s.alg, "+")
	if len(comps) == 1 {
		if s.ed != nil {
			return ed25519.Sign(s.ed, append(append(append([]byte{}, ctx...), 0), msg...))
		}
		sig, _ := s.ml.Sign(nil, msg, &mldsa.Options{Context: string(ctx)})
		return sig
	}
	m := compositeMsg(s.alg, ctx, msg)
	ml, _ := s.ml.Sign(nil, m, &mldsa.Options{})
	return append(ed25519.Sign(s.ed, append([]byte{0}, m...)), ml...)
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func hx(s string) []byte {
	b, err := hex.DecodeString(s)
	must(err)
	return b
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: interop verify FILE | sign FILE | bench")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "verify":
		raw, err := os.ReadFile(os.Args[2])
		must(err)
		var vs []Vector
		must(json.Unmarshal(raw, &vs))
		type res struct {
			Name     string `json:"name"`
			Alg      string `json:"alg"`
			Expect   bool   `json:"expect"`
			Observed bool   `json:"observed"`
			Pass     bool   `json:"pass"`
		}
		out := []res{}
		for _, v := range vs {
			ok := Verify(v.Alg, hx(v.Pub), hx(v.Msg), []byte(v.Ctx), hx(v.Sig))
			out = append(out, res{v.Name, v.Alg, v.Expect, ok, ok == v.Expect})
		}
		b, _ := json.MarshalIndent(out, "", " ")
		fmt.Println(string(b))
	case "sign":
		msg := sha256.Sum256([]byte("pqcm go->python vector"))
		ctx := []byte("pqcm/statement/v1")
		vs := []Vector{}
		for _, alg := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Ed25519",
			"Ed25519+ML-DSA-44", "Ed25519+ML-DSA-65", "Ed25519+ML-DSA-87"} {
			s := newSigner(alg)
			sig := s.sign(msg[:], ctx)
			vs = append(vs, Vector{"go-signed " + alg, alg, hex.EncodeToString(s.pub()),
				hex.EncodeToString(msg[:]), string(ctx), hex.EncodeToString(sig), true})
			bad := append([]byte{}, sig...)
			bad[len(bad)-1] ^= 1
			vs = append(vs, Vector{"go-signed " + alg + " (bit flipped)", alg, hex.EncodeToString(s.pub()),
				hex.EncodeToString(msg[:]), string(ctx), hex.EncodeToString(bad), false})
		}
		b, _ := json.MarshalIndent(vs, "", " ")
		must(os.WriteFile(os.Args[2], b, 0o644))
		fmt.Printf("wrote %d Go-signed vectors\n", len(vs))
	case "bench":
		msg := make([]byte, 459) // size of the real job statement
		ctx := []byte("pqcm/statement/v1")
		type row struct {
			Alg      string  `json:"alg"`
			VerifyUs float64 `json:"verify_median_us"`
			SignUs   float64 `json:"sign_median_us"`
		}
		rows := []row{}
		for _, alg := range []string{"Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
			"Ed25519+ML-DSA-44", "Ed25519+ML-DSA-65", "Ed25519+ML-DSA-87"} {
			s := newSigner(alg)
			sig := s.sign(msg, ctx)
			pub := s.pub()
			med := func(n int, f func()) float64 {
				xs := make([]float64, n)
				for i := range xs {
					t := time.Now()
					f()
					xs[i] = float64(time.Since(t).Nanoseconds()) / 1e3
				}
				sort.Float64s(xs)
				return xs[n/2]
			}
			v := med(2000, func() {
				if !Verify(alg, pub, msg, ctx, sig) {
					panic("verify failed")
				}
			})
			sg := med(500, func() { s.sign(msg, ctx) })
			rows = append(rows, row{alg, v, sg})
		}
		b, _ := json.MarshalIndent(rows, "", " ")
		fmt.Println(string(b))
	}
}
