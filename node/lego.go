package node

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/http01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/alidns"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/providers/dns/dnspod"
	"github.com/go-acme/lego/v4/providers/dns/tencentcloud"
	"github.com/go-acme/lego/v4/registration"
	log "github.com/sirupsen/logrus"
	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/file"
)

var legoEnvMu sync.Mutex

type Lego struct {
	client *lego.Client
	config *panel.CertInfo
}

func NewLego(config *panel.CertInfo) (*Lego, error) {
	l, err := newLegoClient(config)
	if err != nil {
		return nil, err
	}
	err = l.SetProvider()
	if err != nil {
		return nil, fmt.Errorf("set provider error: %s", err)
	}
	return l, nil
}

func newLegoClient(config *panel.CertInfo) (*Lego, error) {
	if config == nil {
		return nil, errors.New("cert config is nil")
	}
	if err := validateCertPath(config.CertFile); err != nil {
		return nil, fmt.Errorf("invalid cert path: %w", err)
	}
	if err := validateCertPath(config.KeyFile); err != nil {
		return nil, fmt.Errorf("invalid key path: %w", err)
	}
	userPath := filepath.Join(filepath.Dir(config.CertFile),
		"user",
		fmt.Sprintf("user-%s.json", config.Email))
	user, err := NewLegoUser(userPath, config.Email)
	if err != nil {
		return nil, fmt.Errorf("create user error: %s", err)
	}
	c := lego.NewConfig(user)
	c.Certificate.KeyType = certcrypto.RSA2048
	client, err := lego.NewClient(c)
	if err != nil {
		return nil, err
	}
	return &Lego{
		client: client,
		config: config,
	}, nil
}

func checkPath(p string) error {
	dir := filepath.Dir(p)
	if dir != "" && dir != "." && !file.IsExist(dir) {
		err := os.MkdirAll(dir, 0755)
		if err != nil {
			return fmt.Errorf("create dir error: %s", err)
		}
	}
	return nil
}

func writeFileAtomic(targetPath string, data []byte, perm os.FileMode) error {
	if err := checkPath(targetPath); err != nil {
		return err
	}
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".v2node-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return err
	}
	_ = os.Chmod(targetPath, perm)
	cleanup = false
	return nil
}

func isAllowedDNSEnvKey(k string) bool {
	if k == "" || strings.ContainsRune(k, '=') || strings.ContainsRune(k, 0) {
		return false
	}
	for _, blockedSuffix := range []string{"_FILE", "_BASE_URL", "_ENDPOINT"} {
		if strings.HasSuffix(k, blockedSuffix) {
			return false
		}
	}
	for _, prefix := range []string{
		"CLOUDFLARE_",
		"CF_",
		"ALICLOUD_",
		"ALIBABA_CLOUD_",
		"DNSPOD_",
		"TENCENTCLOUD_",
		"LEGO_",
	} {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}

// normalizeDNSEnv translates common acme.sh variable names to lego DNS provider env names
// and returns a copy containing trimmed entries.
func normalizeDNSEnv(src map[string]string) map[string]string {
	out := make(map[string]string, len(src))
	for rawK, rawV := range src {
		k := strings.TrimSpace(rawK)
		if k != "" {
			out[k] = strings.TrimSpace(rawV)
		}
	}
	setIfAbsent := func(dst, val string) {
		if val == "" {
			return
		}
		if _, exists := out[dst]; !exists {
			out[dst] = val
		}
	}
	if v, ok := out["CF_Token"]; ok {
		setIfAbsent("CLOUDFLARE_DNS_API_TOKEN", v)
	}
	if v, ok := out["CF_Key"]; ok {
		setIfAbsent("CLOUDFLARE_API_KEY", v)
	}
	if v, ok := out["CF_Email"]; ok {
		setIfAbsent("CLOUDFLARE_EMAIL", v)
	}
	if v, ok := out["Ali_Key"]; ok {
		setIfAbsent("ALICLOUD_ACCESS_KEY", v)
	}
	if v, ok := out["Ali_Secret"]; ok {
		setIfAbsent("ALICLOUD_SECRET_KEY", v)
	}
	if dpID := out["DP_Id"]; dpID != "" {
		if dpKey := out["DP_Key"]; dpKey != "" {
			setIfAbsent("DNSPOD_API_KEY", dpID+","+dpKey)
		}
	}
	return out
}

func newDNSChallengeProvider(provider string) (challenge.Provider, error) {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "cloudflare", "cf":
		return cloudflare.NewDNSProvider()
	case "alidns", "aliyun", "alicloud":
		return alidns.NewDNSProvider()
	case "dnspod":
		return dnspod.NewDNSProvider()
	case "tencentcloud", "qcloud":
		return tencentcloud.NewDNSProvider()
	default:
		return nil, fmt.Errorf("unsupported dns provider %q (supported: cloudflare, alidns, dnspod, tencentcloud)", provider)
	}
}

func withDNSEnv(env map[string]string, fn func() error) error {
	legoEnvMu.Lock()
	defer legoEnvMu.Unlock()

	type prevEnv struct {
		val string
		ok  bool
	}
	normalized := normalizeDNSEnv(env)
	saved := make(map[string]prevEnv, len(normalized))
	restore := func() {
		for sk, sv := range saved {
			if sv.ok {
				_ = os.Setenv(sk, sv.val)
			} else {
				_ = os.Unsetenv(sk)
			}
		}
	}
	defer restore()

	for k, v := range normalized {
		if !isAllowedDNSEnvKey(k) {
			log.WithField("key", k).Warn("Ignoring disallowed DNS env key")
			continue
		}
		prevVal, prevOk := os.LookupEnv(k)
		saved[k] = prevEnv{val: prevVal, ok: prevOk}
		if err := os.Setenv(k, v); err != nil {
			return fmt.Errorf("set env %s error: %w", k, err)
		}
	}
	return fn()
}

func createCertACME(certCfg *panel.CertInfo) error {
	run := func() error {
		l, err := newLegoClient(certCfg)
		if err != nil {
			return fmt.Errorf("create lego object error: %s", err)
		}
		if err := l.setProviderLocked(); err != nil {
			return fmt.Errorf("set provider error: %s", err)
		}
		if err := l.CreateCert(); err != nil {
			return fmt.Errorf("create lego cert error: %s", err)
		}
		return nil
	}
	if certCfg != nil && certCfg.CertMode == "dns" {
		return withDNSEnv(certCfg.DNSEnv, run)
	}
	return run()
}

func renewCertACME(certCfg *panel.CertInfo) (bool, error) {
	var renewed bool
	run := func() error {
		l, err := newLegoClient(certCfg)
		if err != nil {
			return fmt.Errorf("new lego error: %w", err)
		}
		if err := l.setProviderLocked(); err != nil {
			return fmt.Errorf("set provider error: %w", err)
		}
		r, err := l.RenewCert()
		renewed = r
		return err
	}
	var err error
	if certCfg != nil && certCfg.CertMode == "dns" {
		err = withDNSEnv(certCfg.DNSEnv, run)
	} else {
		err = run()
	}
	return renewed, err
}

func (l *Lego) setProviderLocked() error {
	switch l.config.CertMode {
	case "http":
		err := l.client.Challenge.SetHTTP01Provider(http01.NewProviderServer("", "80"))
		if err != nil {
			return err
		}
	case "dns":
		p, err := newDNSChallengeProvider(l.config.Provider)
		if err != nil {
			return fmt.Errorf("create dns challenge provider error: %s", err)
		}
		err = l.client.Challenge.SetDNS01Provider(p)
		if err != nil {
			return fmt.Errorf("set dns provider error: %s", err)
		}
	}
	return nil
}

func (l *Lego) SetProvider() error {
	if l.config != nil && l.config.CertMode == "dns" {
		return withDNSEnv(l.config.DNSEnv, l.setProviderLocked)
	}
	return l.setProviderLocked()
}

func (l *Lego) primaryDomain() string {
	if domains := effectiveCertDomains(l.config); len(domains) > 0 {
		return domains[0]
	}
	if l.config != nil {
		return strings.TrimSpace(l.config.CertDomain)
	}
	return ""
}

func (l *Lego) obtainRequest() (certificate.ObtainRequest, error) {
	domains := effectiveCertDomains(l.config)
	if len(domains) == 0 {
		return certificate.ObtainRequest{}, errors.New("certificate domain is empty")
	}
	return certificate.ObtainRequest{
		Domains: domains,
		Bundle:  true,
	}, nil
}

func (l *Lego) CreateCert() (err error) {
	request, err := l.obtainRequest()
	if err != nil {
		return err
	}
	certificates, err := l.client.Certificate.Obtain(request)
	if err != nil {
		return fmt.Errorf("obtain certificate error: %s", err)
	}
	err = l.writeCert(certificates)
	if err != nil {
		return fmt.Errorf("write certificate error: %s", err)
	}
	return nil
}

func (l *Lego) RenewCert() (bool, error) {
	fileBytes, err := os.ReadFile(l.config.CertFile)
	if err != nil {
		return false, fmt.Errorf("read cert file error: %s", err)
	}
	needRenew, err := l.CheckCert(fileBytes)
	if err != nil {
		return false, fmt.Errorf("check cert error: %s", err)
	}
	if !needRenew {
		return false, nil
	}
	res, err := l.client.Certificate.Renew(certificate.Resource{
		Domain:      l.primaryDomain(),
		Certificate: fileBytes,
	}, true, false, "")
	if err != nil {
		return false, err
	}
	err = l.writeCert(res)
	if err != nil {
		return false, fmt.Errorf("write certificate error: %s", err)
	}
	return true, nil
}

func (l *Lego) CheckCert(file []byte) (bool, error) {
	cert, err := certcrypto.ParsePEMCertificate(file)
	if err != nil {
		return false, err
	}
	notAfter := int(time.Until(cert.NotAfter).Hours() / 24.0)
	if notAfter > 30 {
		return false, nil
	}
	return true, nil
}
func (l *Lego) parseParams(p string) string {
	r := strings.NewReplacer("{domain}", l.primaryDomain(),
		"{email}", l.config.Email)
	return r.Replace(p)
}
func (l *Lego) writeCert(certificates *certificate.Resource) error {
	certPath := l.parseParams(l.config.CertFile)
	if err := validateCertPath(certPath); err != nil {
		return err
	}
	if err := writeFileAtomic(certPath, certificates.Certificate, 0644); err != nil {
		return err
	}
	keyPath := l.parseParams(l.config.KeyFile)
	if err := validateCertPath(keyPath); err != nil {
		return err
	}
	if err := writeFileAtomic(keyPath, certificates.PrivateKey, 0600); err != nil {
		return err
	}
	return nil
}

type User struct {
	Email        string                 `json:"Email"`
	Registration *registration.Resource `json:"Registration"`
	key          crypto.PrivateKey
	KeyEncoded   string `json:"Key"`
}

func (u *User) GetEmail() string {
	return u.Email
}
func (u *User) GetRegistration() *registration.Resource {
	return u.Registration
}
func (u *User) GetPrivateKey() crypto.PrivateKey {
	return u.key
}

func NewLegoUser(path string, email string) (*User, error) {
	var user User
	if file.IsExist(path) {
		err := user.Load(path)
		if err != nil {
			return nil, err
		}
		if user.Email != email {
			user.Registration = nil
			user.Email = email
			err := registerUser(&user, path)
			if err != nil {
				return nil, err
			}
		}
	} else {
		user.Email = email
		err := registerUser(&user, path)
		if err != nil {
			return nil, err
		}
	}
	return &user, nil
}

func registerUser(user *User, path string) error {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate key error: %s", err)
	}
	user.key = privateKey
	c := lego.NewConfig(user)
	client, err := lego.NewClient(c)
	if err != nil {
		return fmt.Errorf("create lego client error: %s", err)
	}
	reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		return err
	}
	user.Registration = reg
	err = user.Save(path)
	if err != nil {
		return fmt.Errorf("save user error: %s", err)
	}
	return nil
}

func EncodePrivate(privKey *ecdsa.PrivateKey) (string, error) {
	encoded, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return "", err
	}
	pemEncoded := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: encoded})
	return string(pemEncoded), nil
}
func (u *User) Save(path string) error {
	ecKey, ok := u.key.(*ecdsa.PrivateKey)
	if !ok || ecKey == nil {
		return errors.New("invalid ECDSA private key")
	}
	var err error
	u.KeyEncoded, err = EncodePrivate(ecKey)
	if err != nil {
		return fmt.Errorf("encode private key error: %w", err)
	}
	data, err := json.Marshal(u)
	u.KeyEncoded = ""
	if err != nil {
		return fmt.Errorf("marshal json error: %s", err)
	}
	return writeFileAtomic(path, append(data, '\n'), 0600)
}

func (u *User) DecodePrivate(pemEncodedPriv string) (*ecdsa.PrivateKey, error) {
	blockPriv, _ := pem.Decode([]byte(pemEncodedPriv))
	if blockPriv == nil {
		return nil, errors.New("invalid PEM private key")
	}
	x509EncodedPriv := blockPriv.Bytes
	privateKey, err := x509.ParseECPrivateKey(x509EncodedPriv)
	return privateKey, err
}

func (u *User) Load(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("open file error: %s", err)
	}

	err = json.Unmarshal(data, u)
	if err != nil {
		return fmt.Errorf("unmarshal json error: %s", err)
	}
	u.key, err = u.DecodePrivate(u.KeyEncoded)
	if err != nil {
		return fmt.Errorf("decode private key error: %s", err)
	}
	return nil
}
