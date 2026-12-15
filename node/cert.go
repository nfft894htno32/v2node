package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	panel "github.com/wyx2685/v2node/api/v2board"
)

func validateCertPath(p string) error {
	if p == "" {
		return errors.New("cert file path or key file path not exist")
	}
	if strings.ContainsRune(p, 0) {
		return errors.New("cert file path contains null byte")
	}
	if slices.Contains(strings.Split(filepath.ToSlash(p), "/"), "..") {
		return errors.New("cert file path contains path traversal")
	}
	if slices.Contains(strings.Split(filepath.ToSlash(filepath.Clean(p)), "/"), "..") {
		return errors.New("cert file path contains path traversal")
	}
	return nil
}

func sanitizeCertDomains(domains ...string) []string {
	out := make([]string, 0, len(domains))
	seen := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		key := strings.ToLower(d)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, d)
	}
	return out
}

func effectiveCertDomains(cert *panel.CertInfo) []string {
	if cert == nil {
		return nil
	}
	if domains := sanitizeCertDomains(cert.CertDomains...); len(domains) > 0 {
		return domains
	}
	return sanitizeCertDomains(cert.CertDomain)
}

func isExistingCertValidForDomain(certPath, keyPath string, domains ...string) bool {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil || len(pair.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return false
	}
	if time.Now().Add(5 * time.Minute).After(leaf.NotAfter) {
		return false
	}
	for _, domain := range sanitizeCertDomains(domains...) {
		if err := leaf.VerifyHostname(domain); err != nil {
			return false
		}
	}
	return true
}

func computeCertPairHash(certPath, keyPath string) ([32]byte, bool) {
	if certPath == "" || keyPath == "" {
		return [32]byte{}, false
	}
	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		return [32]byte{}, false
	}
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		return [32]byte{}, false
	}
	h := sha256.New()
	_, _ = h.Write(certBytes)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(keyBytes)
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, true
}

func (c *Controller) recordCertHashLocked() {
	if c.info == nil || c.info.Common == nil || c.info.Common.CertInfo == nil {
		c.hasCertHash = false
		return
	}
	cert := c.info.Common.CertInfo
	if cert.CertMode == "none" || cert.CertMode == "" {
		c.hasCertHash = false
		return
	}
	sum, ok := computeCertPairHash(cert.CertFile, cert.KeyFile)
	c.certHash = sum
	c.hasCertHash = ok
}

func (c *Controller) checkCertFileUpdatedLocked() bool {
	if c.info == nil || c.info.Security != panel.Tls || c.info.Common == nil || c.info.Common.CertInfo == nil {
		return false
	}
	cert := c.info.Common.CertInfo
	switch cert.CertMode {
	case "file", "dns", "http", "remote":
	default:
		return false
	}
	sum, ok := computeCertPairHash(cert.CertFile, cert.KeyFile)
	if !ok {
		return false
	}
	if !c.hasCertHash || sum != c.certHash {
		if _, err := tls.LoadX509KeyPair(cert.CertFile, cert.KeyFile); err != nil {
			log.WithFields(log.Fields{
				"tag": c.tag,
				"err": err,
			}).Debug("Skipping certificate reload until cert/key pair matches on disk")
			return false
		}
		c.certHash = sum
		c.hasCertHash = true
		return true
	}
	return false
}

func (c *Controller) reloadCertInboundLocked() {
	if c.info == nil {
		return
	}
	c.recordCertHashLocked()
	if err := c.reloadInboundLocked(c.info); err != nil {
		if errors.Is(err, errInboundPreserved) {
			log.WithFields(log.Fields{"tag": c.tag, "err": err}).Error("Hot reload cert inbound failed; keeping previous inbound active")
			return
		}
		log.WithFields(log.Fields{"tag": c.tag, "err": err}).Warn("Hot reload cert inbound failed, requesting full reload")
		c.triggerFullReload()
	}
}

func (c *Controller) renewCertTask(_ context.Context) error {
	c.mu.Lock()
	if c.info == nil || c.info.Common == nil || c.info.Common.CertInfo == nil {
		c.mu.Unlock()
		return nil
	}
	certInfo := c.info.Common.CertInfo
	tag := c.tag
	c.mu.Unlock()

	renewed, err := renewCertACME(certInfo)
	if err != nil {
		log.WithField("tag", tag).Info("renew cert error: ", err)
		return nil
	}
	if renewed {
		log.WithField("tag", tag).Info("Certificate renewed, reloading inbound")
		c.mu.Lock()
		c.reloadCertInboundLocked()
		c.mu.Unlock()
	}
	return nil
}

func (c *Controller) requestCertLocked() error {
	cert := c.info.Common.CertInfo
	if cert == nil {
		return errors.New("cert info is nil")
	}
	switch cert.CertMode {
	case "none", "":
		c.hasCertHash = false
		return nil
	case "file":
		if err := validateCertPath(cert.CertFile); err != nil {
			return err
		}
		if err := validateCertPath(cert.KeyFile); err != nil {
			return err
		}
	case "dns", "http":
		if err := validateCertPath(cert.CertFile); err != nil {
			return err
		}
		if err := validateCertPath(cert.KeyFile); err != nil {
			return err
		}
		domains := effectiveCertDomains(cert)
		if isExistingCertValidForDomain(cert.CertFile, cert.KeyFile, domains...) {
			c.recordCertHashLocked()
			return nil
		}
		if err := createCertACME(cert); err != nil {
			return err
		}
	case "self":
		if err := validateCertPath(cert.CertFile); err != nil {
			return err
		}
		if err := validateCertPath(cert.KeyFile); err != nil {
			return err
		}
		domains := effectiveCertDomains(cert)
		if isExistingCertValidForDomain(cert.CertFile, cert.KeyFile, domains...) {
			c.recordCertHashLocked()
			return nil
		}
		var primary string
		var extra []string
		if len(domains) > 0 {
			primary = domains[0]
			extra = domains[1:]
		}
		if err := generateSelfSslCertificate(primary, cert.CertFile, cert.KeyFile, extra...); err != nil {
			return fmt.Errorf("generate self cert error: %s", err)
		}
	case "remote":
		if err := validateCertPath(cert.CertFile); err != nil {
			return err
		}
		if err := validateCertPath(cert.KeyFile); err != nil {
			return err
		}
		if cert.TlsCert == "" || cert.TlsKey == "" {
			return fmt.Errorf("tls cert or tls key not exist")
		}
		wantCert := []byte(cert.TlsCert)
		wantKey := []byte(cert.TlsKey)
		if _, err := tls.X509KeyPair(wantCert, wantKey); err != nil {
			return fmt.Errorf("invalid remote cert/key pair: %w", err)
		}
		existingCert, certErr := os.ReadFile(cert.CertFile)
		existingKey, keyErr := os.ReadFile(cert.KeyFile)
		if certErr == nil && keyErr == nil && bytes.Equal(existingCert, wantCert) && bytes.Equal(existingKey, wantKey) {
			_ = os.Chmod(cert.KeyFile, 0600)
			c.recordCertHashLocked()
			return nil
		}
		if err := writeFileAtomic(cert.CertFile, wantCert, 0644); err != nil {
			return fmt.Errorf("write remote cert error: %s", err)
		}
		if err := writeFileAtomic(cert.KeyFile, wantKey, 0600); err != nil {
			return fmt.Errorf("write remote key error: %s", err)
		}

	default:
		return fmt.Errorf("unsupported certmode: %s", cert.CertMode)
	}
	c.recordCertHashLocked()
	return nil
}

func (c *Controller) requestCert() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.requestCertLocked()
}

func generateSelfSslCertificate(domain, certPath, keyPath string, extraDomains ...string) error {
	domains := sanitizeCertDomains(append([]string{domain}, extraDomains...)...)
	if len(domains) == 0 {
		domains = []string{"localhost"}
	}
	if err := validateCertPath(certPath); err != nil {
		return err
	}
	if err := validateCertPath(keyPath); err != nil {
		return err
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		serialNumber = big.NewInt(time.Now().UnixNano())
	}
	var dnsNames []string
	var ipAddrs []net.IP
	for _, d := range domains {
		if ip := net.ParseIP(d); ip != nil {
			ipAddrs = append(ipAddrs, ip)
		} else {
			dnsNames = append(dnsNames, d)
		}
	}
	tmpl := &x509.Certificate{
		Version:      3,
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: domains[0],
		},
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(30, 0, 0),
	}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert,
	})
	if err := writeFileAtomic(certPath, certPEM, 0644); err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	if err := writeFileAtomic(keyPath, keyPEM, 0600); err != nil {
		return err
	}
	return nil
}
