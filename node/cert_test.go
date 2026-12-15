package node

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	panel "github.com/wyx2685/v2node/api/v2board"
)

func TestValidateCertPathAndDNSEnvWhitelist(t *testing.T) {
	for _, bad := range []string{"", "../etc/passwd", "/etc/v2node/../../root/key", "bad\x00path"} {
		if err := validateCertPath(bad); err == nil {
			t.Errorf("expected validateCertPath(%q) to fail", bad)
		}
	}
	if err := validateCertPath("/etc/v2node/vless1.cer"); err != nil {
		t.Errorf("expected valid path to pass, got %v", err)
	}

	for _, allowed := range []string{"CLOUDFLARE_DNS_API_TOKEN", "CF_API_EMAIL", "ALICLOUD_ACCESS_KEY", "DNSPOD_API_KEY", "TENCENTCLOUD_SECRET_ID"} {
		if !isAllowedDNSEnvKey(allowed) {
			t.Errorf("expected %s to be allowed", allowed)
		}
	}
	for _, blocked := range []string{"LD_PRELOAD", "PATH", "HTTP_PROXY", "GODEBUG", "BAD=KEY", ""} {
		if isAllowedDNSEnvKey(blocked) {
			t.Errorf("expected %q to be blocked", blocked)
		}
	}
}

func makePEMPairForDomain(t *testing.T, domain string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	cPath := filepath.Join(dir, "gen.cer")
	kPath := filepath.Join(dir, "gen.key")
	if err := generateSelfSslCertificate(domain, cPath, kPath); err != nil {
		t.Fatalf("generateSelfSslCertificate(%s) failed: %v", domain, err)
	}
	cBytes, err := os.ReadFile(cPath)
	if err != nil {
		t.Fatal(err)
	}
	kBytes, err := os.ReadFile(kPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(cBytes), string(kBytes)
}

func TestRemoteCertRotationUpdatesFilesAndRejectsInvalidPEM(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "node.cer")
	keyPath := filepath.Join(dir, "node.key")
	certV1, keyV1 := makePEMPairForDomain(t, "v1.example.com")
	certV2, keyV2 := makePEMPairForDomain(t, "v2.example.com")

	ctrl := &Controller{
		info: &panel.NodeInfo{
			Security: panel.Tls,
			Common: &panel.CommonNode{
				CertInfo: &panel.CertInfo{
					CertMode: "remote",
					CertFile: certPath,
					KeyFile:  keyPath,
					TlsCert:  certV1,
					TlsKey:   keyV1,
				},
			},
		},
	}

	if err := ctrl.requestCert(); err != nil {
		t.Fatalf("first remote requestCert failed: %v", err)
	}
	if got, _ := os.ReadFile(certPath); string(got) != certV1 {
		t.Fatalf("unexpected certV1 content")
	}

	// Reject malformed PEM without clobbering existing valid files on disk.
	ctrl.info.Common.CertInfo.TlsCert = "NOT-A-CERT"
	ctrl.info.Common.CertInfo.TlsKey = "NOT-A-KEY"
	if err := ctrl.requestCert(); err == nil {
		t.Fatalf("expected invalid remote PEM to be rejected")
	}
	if got, _ := os.ReadFile(certPath); string(got) != certV1 {
		t.Fatalf("invalid remote PEM overwrite corrupted existing cert on disk")
	}

	// Rotate to valid V2 cert/key pair
	ctrl.info.Common.CertInfo.TlsCert = certV2
	ctrl.info.Common.CertInfo.TlsKey = keyV2
	if err := ctrl.requestCert(); err != nil {
		t.Fatalf("rotated remote requestCert failed: %v", err)
	}
	if got, _ := os.ReadFile(certPath); string(got) != certV2 {
		t.Fatalf("remote cert rotation did not overwrite disk file")
	}
	if got, _ := os.ReadFile(keyPath); string(got) != keyV2 {
		t.Fatalf("remote key rotation did not overwrite disk file")
	}
}

func TestSelfCertDomainChangeRegenerates(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "self.cer")
	keyPath := filepath.Join(dir, "self.key")

	ctrl := &Controller{
		info: &panel.NodeInfo{
			Security: panel.Tls,
			Common: &panel.CommonNode{
				CertInfo: &panel.CertInfo{
					CertMode:   "self",
					CertDomain: "a.example.com",
					CertFile:   certPath,
					KeyFile:    keyPath,
				},
			},
		},
	}
	if err := ctrl.requestCert(); err != nil {
		t.Fatalf("initial self cert failed: %v", err)
	}
	if !isExistingCertValidForDomain(certPath, keyPath, "a.example.com") {
		t.Fatalf("expected cert valid for a.example.com")
	}
	if isExistingCertValidForDomain(certPath, keyPath, "b.example.com") {
		t.Fatalf("expected cert NOT valid for b.example.com")
	}
	firstCert, _ := os.ReadFile(certPath)
	ctrl.info.Common.CertInfo.CertDomain = "b.example.com"
	if err := ctrl.requestCert(); err != nil {
		t.Fatalf("domain-changed self cert regeneration failed: %v", err)
	}
	secondCert, _ := os.ReadFile(certPath)
	if string(firstCert) == string(secondCert) || !isExistingCertValidForDomain(certPath, keyPath, "b.example.com") {
		t.Fatalf("expected self cert to re-sign for new domain b.example.com")
	}
}

func TestNormalizeDNSEnvAliasesAndBlockedSuffixes(t *testing.T) {
	norm := normalizeDNSEnv(map[string]string{
		"CF_Token":   " cf-tok ",
		"Ali_Key":    "ak",
		"Ali_Secret": "sk",
		"DP_Id":      "123",
		"DP_Key":     "xyz",
	})
	if norm["CLOUDFLARE_DNS_API_TOKEN"] != "cf-tok" || norm["ALICLOUD_ACCESS_KEY"] != "ak" || norm["ALICLOUD_SECRET_KEY"] != "sk" || norm["DNSPOD_API_KEY"] != "123,xyz" {
		t.Fatalf("unexpected normalizeDNSEnv result: %+v", norm)
	}
	for _, k := range []string{"CLOUDFLARE_API_TOKEN_FILE", "CF_API_KEY_FILE", "ALICLOUD_ENDPOINT", "DNSPOD_BASE_URL"} {
		if isAllowedDNSEnvKey(k) {
			t.Errorf("expected dangerous suffix key %s to be blocked", k)
		}
	}
}

func TestGenerateSelfSslCertificateUsesRSAPEMHeader(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "self.cer")
	keyPath := filepath.Join(dir, "self.key")

	if err := generateSelfSslCertificate("self.example.com", certPath, keyPath); err != nil {
		t.Fatalf("generateSelfSslCertificate failed: %v", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(keyPEM), "BEGIN RSA PRIVATE KEY") {
		t.Fatalf("expected RSA PRIVATE KEY header, got:\n%s", string(keyPEM))
	}
}

func TestCheckCertFileUpdatedSkipsMismatchedHalfWrittenPair(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "node.cer")
	keyPath := filepath.Join(dir, "node.key")
	certV1, keyV1 := makePEMPairForDomain(t, "v1.example.com")
	certV2, keyV2 := makePEMPairForDomain(t, "v2.example.com")

	if err := os.WriteFile(certPath, []byte(certV1), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(keyV1), 0600); err != nil {
		t.Fatal(err)
	}

	ctrl := &Controller{
		tag: "test-cert-race",
		info: &panel.NodeInfo{
			Security: panel.Tls,
			Common: &panel.CommonNode{
				CertInfo: &panel.CertInfo{
					CertMode: "file",
					CertFile: certPath,
					KeyFile:  keyPath,
				},
			},
		},
	}
	ctrl.recordCertHashLocked()
	if ctrl.checkCertFileUpdatedLocked() {
		t.Fatalf("expected no update when cert/key on disk have not changed")
	}

	// Simulate mid-update race: certPath already replaced with certV2, keyPath still holds keyV1.
	if err := os.WriteFile(certPath, []byte(certV2), 0644); err != nil {
		t.Fatal(err)
	}
	if ctrl.checkCertFileUpdatedLocked() {
		t.Fatalf("expected checkCertFileUpdatedLocked to reject mismatched certV2+keyV1 pair")
	}

	// Now keyV2 lands on disk; because certHash was NOT prematurely updated, next check detects & validates it.
	if err := os.WriteFile(keyPath, []byte(keyV2), 0600); err != nil {
		t.Fatal(err)
	}
	if !ctrl.checkCertFileUpdatedLocked() {
		t.Fatalf("expected checkCertFileUpdatedLocked to return true once matching keyV2 landed")
	}
	if ctrl.checkCertFileUpdatedLocked() {
		t.Fatalf("expected subsequent check with unchanged certV2+keyV2 to return false")
	}
}

func TestMultiDomainSANValidationSelfSignAndLegoObtainRequest(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "multi.cer")
	keyPath := filepath.Join(dir, "multi.key")

	ctrl := &Controller{
		info: &panel.NodeInfo{
			Security: panel.Tls,
			Common: &panel.CommonNode{
				CertInfo: &panel.CertInfo{
					CertMode:    "self",
					CertDomain:  "a.example.com",
					CertDomains: []string{"a.example.com", "b.example.com"},
					CertFile:    certPath,
					KeyFile:     keyPath,
				},
			},
		},
	}
	if err := ctrl.requestCert(); err != nil {
		t.Fatalf("multi-SAN self cert generation failed: %v", err)
	}
	if !isExistingCertValidForDomain(certPath, keyPath, "a.example.com", "b.example.com") {
		t.Fatalf("expected self cert to contain both a.example.com and b.example.com SANs")
	}
	if isExistingCertValidForDomain(certPath, keyPath, "a.example.com", "b.example.com", "c.example.com") {
		t.Fatalf("expected self cert NOT to validate missing SAN c.example.com")
	}

	// Adding a third SAN must regenerate the self-signed certificate so all 3 SANs are covered.
	ctrl.info.Common.CertInfo.CertDomains = []string{"a.example.com", "b.example.com", "c.example.com"}
	if err := ctrl.requestCert(); err != nil {
		t.Fatalf("multi-SAN regeneration failed: %v", err)
	}
	if !isExistingCertValidForDomain(certPath, keyPath, "a.example.com", "b.example.com", "c.example.com") {
		t.Fatalf("expected regenerated cert to cover all 3 SANs")
	}

	// Verify Lego.obtainRequest populates ObtainRequest.Domains with all deduplicated SANs.
	l := &Lego{
		config: &panel.CertInfo{
			CertDomain:  "a.example.com",
			CertDomains: []string{"a.example.com", " b.example.com ", "A.EXAMPLE.COM", "c.example.com"},
		},
	}
	req, err := l.obtainRequest()
	if err != nil {
		t.Fatalf("Lego.obtainRequest failed: %v", err)
	}
	want := []string{"a.example.com", "b.example.com", "c.example.com"}
	if !reflect.DeepEqual(req.Domains, want) {
		t.Fatalf("expected Lego ObtainRequest.Domains=%v, got %v", want, req.Domains)
	}
}
