// Command slhsvc gives the Python PoC SLH-DSA (FIPS 205), which
// pyca/cryptography does not implement, through Cloudflare CIRCL. It reads one
// JSON request per line on stdin and writes one JSON reply per line:
//
//	{"op":"gen","alg":"SLH-DSA-SHA2-128s"}                 -> {"priv":hex,"pub":hex}
//	{"op":"sign","alg":..,"priv":hex,"msg":hex,"ctx":hex}  -> {"sig":hex}
//	{"op":"verify","alg":..,"pub":hex,"msg":hex,"ctx":hex,"sig":hex} -> {"ok":bool}
//
// Errors come back as {"error":"..."}. Keys are CIRCL's binary encodings
// (FIPS 205 order: seed || prf || public seed || root for a private key).
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/cloudflare/circl/sign/slhdsa"
)

type req struct {
	Op, Alg, Priv, Pub, Msg, Ctx, Sig string
}

func id(alg string) (slhdsa.ID, error) {
	return slhdsa.IDByName(alg)
}

func handle(r req) (map[string]any, error) {
	i, err := id(r.Alg)
	if err != nil {
		return nil, err
	}
	msg, _ := hex.DecodeString(r.Msg)
	ctx, _ := hex.DecodeString(r.Ctx)
	switch r.Op {
	case "gen":
		pub, priv, err := slhdsa.GenerateKey(rand.Reader, i)
		if err != nil {
			return nil, err
		}
		pb, _ := pub.MarshalBinary()
		sb, _ := priv.MarshalBinary()
		return map[string]any{"pub": hex.EncodeToString(pb), "priv": hex.EncodeToString(sb)}, nil
	case "sign":
		b, err := hex.DecodeString(r.Priv)
		if err != nil {
			return nil, err
		}
		priv := slhdsa.PrivateKey{ID: i}
		if err := priv.UnmarshalBinary(b); err != nil {
			return nil, err
		}
		sig, err := slhdsa.SignRandomized(&priv, rand.Reader, slhdsa.NewMessage(msg), ctx)
		if err != nil {
			return nil, err
		}
		return map[string]any{"sig": hex.EncodeToString(sig)}, nil
	case "verify":
		b, err := hex.DecodeString(r.Pub)
		sig, err2 := hex.DecodeString(r.Sig)
		if err != nil || err2 != nil {
			return map[string]any{"ok": false}, nil
		}
		pub := slhdsa.PublicKey{ID: i}
		if pub.UnmarshalBinary(b) != nil {
			return map[string]any{"ok": false}, nil
		}
		return map[string]any{"ok": slhdsa.Verify(&pub, slhdsa.NewMessage(msg), sig, ctx)}, nil
	}
	return nil, fmt.Errorf("unknown op %q", r.Op)
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<26)
	out := json.NewEncoder(os.Stdout)
	for in.Scan() {
		var r req
		var rep map[string]any
		err := json.Unmarshal(in.Bytes(), &r)
		if err == nil {
			rep, err = handle(r)
		}
		if err != nil {
			rep = map[string]any{"error": err.Error()}
		}
		if out.Encode(rep) != nil {
			os.Exit(1)
		}
	}
}
