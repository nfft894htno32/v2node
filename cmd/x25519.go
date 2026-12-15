package cmd

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

func newX25519Command() *cobra.Command {
	var inputKey string
	cmd := &cobra.Command{
		Use:          "x25519",
		Short:        "Generate key pair for X25519 key exchange",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(c *cobra.Command, _ []string) error {
			priv, pub, err := generateX25519KeyPair(inputKey)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(c.OutOrStdout(), "Private key: %s\nPublic key: %s\n", priv, pub)
			return err
		},
	}
	cmd.Flags().StringVarP(&inputKey, "input", "i", "", "Input private key (base64.RawURLEncoding)")
	return cmd
}

func init() {
	command.AddCommand(newX25519Command())
}

func decodeX25519PrivateKey(input string) ([]byte, error) {
	cleaned := strings.TrimSpace(input)
	encodings := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	}
	for _, enc := range encodings {
		if decoded, err := enc.DecodeString(cleaned); err == nil {
			if len(decoded) != 32 {
				return nil, fmt.Errorf("invalid length of X25519 private key: got %d bytes, want 32", len(decoded))
			}
			return decoded, nil
		}
	}
	return nil, errors.New("invalid base64 X25519 private key")
}

func generateX25519KeyPair(input string) (privB64, pubB64 string, err error) {
	var rawPriv []byte
	if strings.TrimSpace(input) != "" {
		rawPriv, err = decodeX25519PrivateKey(input)
		if err != nil {
			return "", "", err
		}
	} else {
		rawPriv = make([]byte, 32)
		if _, err := rand.Read(rawPriv); err != nil {
			return "", "", fmt.Errorf("read random bytes failed: %w", err)
		}
		rawPriv[0] &= 248
		rawPriv[31] &= 127
		rawPriv[31] |= 64
	}
	privKey, err := ecdh.X25519().NewPrivateKey(rawPriv)
	if err != nil {
		return "", "", fmt.Errorf("create X25519 private key failed: %w", err)
	}
	privB64 = base64.RawURLEncoding.EncodeToString(privKey.Bytes())
	pubB64 = base64.RawURLEncoding.EncodeToString(privKey.PublicKey().Bytes())
	return privB64, pubB64, nil
}
