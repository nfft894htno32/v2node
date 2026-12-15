package cmd

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/wyx2685/v2node/conf"
	"github.com/wyx2685/v2node/core"
	"github.com/wyx2685/v2node/node"
)

func parseX25519Output(t *testing.T, out string) (priv, pub string) {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(line, "Private key:"); ok {
			priv = strings.TrimSpace(after)
		} else if after, ok := strings.CutPrefix(line, "Public key:"); ok {
			pub = strings.TrimSpace(after)
		}
	}
	if priv == "" || pub == "" {
		t.Fatalf("failed to parse Private/Public key from output:\n%s", out)
	}
	return priv, pub
}

func TestX25519CommandRandomAndDeterministicInput(t *testing.T) {
	runCmd := func(args ...string) (string, error) {
		root := &cobra.Command{Use: "v2node", SilenceErrors: true}
		root.AddCommand(newX25519Command())
		var buf bytes.Buffer
		root.SetOut(&buf)
		root.SetErr(&buf)
		root.SetArgs(append([]string{"x25519"}, args...))
		err := root.Execute()
		return buf.String(), err
	}

	out1, err := runCmd()
	if err != nil {
		t.Fatalf("v2node x25519 failed: %v", err)
	}
	priv1, pub1 := parseX25519Output(t, out1)

	privBytes, err := base64.RawURLEncoding.DecodeString(priv1)
	if err != nil || len(privBytes) != 32 {
		t.Fatalf("expected 32-byte RawURLEncoding private key, got %q err=%v", priv1, err)
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(pub1)
	if err != nil || len(pubBytes) != 32 {
		t.Fatalf("expected 32-byte RawURLEncoding public key, got %q err=%v", pub1, err)
	}
	ecdhKey, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		t.Fatalf("ecdh.X25519().NewPrivateKey failed: %v", err)
	}
	if !bytes.Equal(ecdhKey.PublicKey().Bytes(), pubBytes) {
		t.Fatalf("derived public key mismatch")
	}

	// Deterministic derivation via -i and --input
	for _, flag := range []string{"-i", "--input"} {
		outDerived, err := runCmd(flag, priv1)
		if err != nil {
			t.Fatalf("v2node x25519 %s failed: %v", flag, err)
		}
		dPriv, dPub := parseX25519Output(t, outDerived)
		if dPriv != priv1 || dPub != pub1 {
			t.Fatalf("round-trip mismatch for %s: got (%s, %s), want (%s, %s)", flag, dPriv, dPub, priv1, pub1)
		}
	}

	// Also verify compatibility with unclamped crypto/ecdh GenerateKey output
	stdPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stdPrivB64 := base64.RawURLEncoding.EncodeToString(stdPriv.Bytes())
	stdPubB64 := base64.RawURLEncoding.EncodeToString(stdPriv.PublicKey().Bytes())
	outStd, err := runCmd("-i", stdPrivB64)
	if err != nil {
		t.Fatalf("v2node x25519 -i stdKey failed: %v", err)
	}
	_, gotStdPub := parseX25519Output(t, outStd)
	if gotStdPub != stdPubB64 {
		t.Fatalf("expected derived public key %s, got %s", stdPubB64, gotStdPub)
	}

	// Reject malformed or wrong-length private keys
	for _, bad := range []string{"not@base64!", base64.RawURLEncoding.EncodeToString([]byte("too-short"))} {
		if _, err := runCmd("-i", bad); err == nil {
			t.Fatalf("expected error for invalid private key %q", bad)
		}
	}
}

func TestReloadPreFlightRejectsBadInboundWithoutClosingActiveCore(t *testing.T) {
	// Panel server returns an invalid REALITY inbound (bad private_key) for node reload.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"protocol": "vless",
			"listen_ip": "127.0.0.1",
			"server_port": 443,
			"tls": 2,
			"network": "tcp",
			"tls_settings": {
				"dest": "www.example.com:443",
				"server_names": ["www.example.com"],
				"short_ids": ["01234567"],
				"private_key": "INVALID_SHORT_KEY"
			}
		}`))
	}))
	t.Cleanup(srv.Close)

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	cfgJSON := fmt.Sprintf(`{
		"Log": {"Level": "error"},
		"Nodes": [{"ApiHost": %q, "NodeID": 1, "ApiKey": "test-token", "Timeout": 5}]
	}`, srv.URL)
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0600); err != nil {
		t.Fatal(err)
	}

	activeCore := core.New(conf.New())
	if err := activeCore.Start(nil); err != nil {
		t.Fatalf("activeCore.Start failed: %v", err)
	}
	t.Cleanup(func() { _ = activeCore.Close() })

	var activeNodes *node.Node
	err := reload(cfgPath, &activeNodes, &activeCore)
	if err == nil {
		t.Fatalf("expected reload pre-flight to fail on invalid REALITY private_key")
	}
	if !strings.Contains(err.Error(), "validate core config failed") {
		t.Fatalf("expected pre-flight validation error message, got: %v", err)
	}
	if activeCore == nil || activeCore.Server == nil {
		t.Fatalf("expected active V2Core instance to remain running after failed pre-flight reload")
	}
}
