// Command interop checks factlog's checkpoints against an independent C2SP
// implementation (filippo.io/torchwood and Go's crypto/mldsa).
//
//	go run . derive SECRET_HEX ORIGIN         print the log vkeys Go derives from the secret
//	go run . verify NOTE VKEY_FILE            open the note with each vkey on its own
//	go run . cosign NOTE NAME SEED_HEX ALG    print a witness vkey and cosignature line (mldsa|ed25519)
package main

import (
	"bufio"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "interop:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	switch {
	case len(args) == 3 && args[0] == "derive":
		secret, err := hex.DecodeString(args[1])
		if err != nil {
			return err
		}
		seed := sha256.Sum256(append([]byte("factlog/v1/ml-dsa-44\n"), secret...))
		pq, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed[:])
		if err != nil {
			return err
		}
		signer, err := torchwood.NewCosignatureSigner(args[2], pq)
		if err != nil {
			return err
		}
		fmt.Println(signer.Verifier().String())
		ed := ed25519.NewKeyFromSeed(secret).Public().(ed25519.PublicKey)
		vkey, err := note.NewEd25519VerifierKey(args[2], ed)
		if err != nil {
			return err
		}
		fmt.Println(vkey)
		return nil
	case len(args) == 3 && args[0] == "verify":
		msg, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
		f, err := os.Open(args[2])
		if err != nil {
			return err
		}
		defer f.Close()
		lines := bufio.NewScanner(f)
		lines.Buffer(nil, 1<<16)
		count := 0
		for lines.Scan() {
			vkey := strings.TrimSpace(lines.Text())
			if vkey == "" {
				continue
			}
			v, err := torchwood.NewLogVerifier(vkey)
			if err != nil {
				return fmt.Errorf("vkey %d: %w", count+1, err)
			}
			n, err := note.Open(msg, note.VerifierList(v))
			if err != nil {
				return fmt.Errorf("vkey %d: %w", count+1, err)
			}
			if len(n.Sigs) != 1 {
				return fmt.Errorf("vkey %d: %d signatures verified", count+1, len(n.Sigs))
			}
			count++
		}
		if count == 0 {
			return fmt.Errorf("no vkeys")
		}
		fmt.Printf("ok: %d vkeys\n", count)
		return lines.Err()
	case len(args) == 5 && args[0] == "cosign":
		msg, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
		seed, err := hex.DecodeString(args[3])
		if err != nil {
			return err
		}
		var key crypto.Signer
		switch args[4] {
		case "mldsa":
			key, err = mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
		case "ed25519":
			key = ed25519.NewKeyFromSeed(seed)
		default:
			err = fmt.Errorf("unknown algorithm %q", args[4])
		}
		if err != nil {
			return err
		}
		signer, err := torchwood.NewCosignatureSigner(args[2], key)
		if err != nil {
			return err
		}
		text, _, ok := strings.Cut(string(msg), "\n\n")
		if !ok {
			return fmt.Errorf("no signatures in note")
		}
		signed, err := note.Sign(&note.Note{Text: text + "\n"}, signer)
		if err != nil {
			return err
		}
		_, sig, _ := strings.Cut(string(signed), "\n\n")
		fmt.Println(signer.Verifier().String())
		fmt.Print(sig)
		return nil
	}
	return fmt.Errorf("usage: derive SECRET_HEX ORIGIN | verify NOTE VKEY_FILE | cosign NOTE NAME SEED_HEX mldsa|ed25519")
}
