package acme

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"github.com/Rson9/cert-tool/internal/buildinfo"
	"github.com/Rson9/cert-tool/internal/nginx"
	"github.com/Rson9/cert-tool/internal/sysutil"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
)

// ==========================================
// ACME engine (built on github.com/go-acme/lego)
// ==========================================

const (
	DefaultAccountDir = "/etc/cert-tool/account"
	AccountKeyFile    = "account.key"
	accountRegFile    = "account.json"

	caProduction = lego.LEDirectoryProduction
	caStaging    = lego.LEDirectoryStaging
)

// acmeUser implements registration.User on top of a local account key.
type acmeUser struct {
	email string
	key   crypto.PrivateKey
	reg   *registration.Resource
}

func (u *acmeUser) GetEmail() string                        { return u.email }
func (u *acmeUser) GetPrivateKey() crypto.PrivateKey        { return u.key }
func (u *acmeUser) GetRegistration() *registration.Resource { return u.reg }

// IssueRequest describes one certificate issuance.
type IssueRequest struct {
	Domains     []string // first entry becomes the CN
	DNSProvider string   // empty = HTTP-01 via webroot
	WebrootDir  string   // used for HTTP-01
	Email       string   // ACME account e-mail
	AccountDir  string   // where the ACME account key/registration live
	Staging     bool     // use the Let's Encrypt staging environment

	// cadirURL and httpClient override the CA directory and HTTP client.
	// Production callers leave them empty; tests point the client at a local
	// mock ACME server instead of Let's Encrypt.
	cadirURL   string
	httpClient *http.Client
}

// ObtainCertificate runs a full ACME order and returns the issued certificate.
// Challenge solving is delegated to the shared webroot (HTTP-01) or to a DNS
// provider (DNS-01, required for wildcard domains).
func ObtainCertificate(req IssueRequest) (*certificate.Resource, error) {
	client, _, err := ensureACMEAccount(req)
	if err != nil {
		return nil, err
	}

	// Set up the challenge solver.
	if req.DNSProvider != "" {
		provider, err := NewDNSProvider(req.DNSProvider)
		if err != nil {
			return nil, err
		}
		// Persist the credentials used for this provider so the daily cron
		// renewal can authenticate without the original shell environment.
		_ = SaveProviderCredentials(req.DNSProvider)
		if err := client.Challenge.SetDNS01Provider(provider); err != nil {
			return nil, fmt.Errorf("cannot use DNS provider %q: %w", req.DNSProvider, err)
		}
	} else {
		if err := client.Challenge.SetHTTP01Provider(newWebrootProvider(req.WebrootDir)); err != nil {
			return nil, fmt.Errorf("cannot use HTTP-01 webroot provider: %w", err)
		}
	}

	resource, err := client.Certificate.Obtain(certificate.ObtainRequest{
		Domains: req.Domains,
		Bundle:  true,
	})
	if err != nil {
		return nil, fmt.Errorf("certificate issuance failed: %w", err)
	}
	return resource, nil
}

// ensureACMEAccount loads the local ACME account and returns a client that is
// ready to place orders. It registers a new account only when none has been
// stored yet; an existing account is reused as-is.
//
// Re-registering is not merely wasteful. When a registration has been loaded,
// lego builds the client with the account URI as the JWS KID, so a subsequent
// Register call signs the request with that KID. The ACME new-account endpoint
// requires a JWS with an embedded JWK, which makes every retry fail with:
//
//	400 malformed :: Unable to validate JWS :: No embedded JWK in JWS header
var accountMu sync.Mutex

func ensureACMEAccount(req IssueRequest) (*lego.Client, *acmeUser, error) {
	// Serialize account loading/registration: concurrent first-time issuance
	// (cert apply workers) would otherwise register multiple accounts and
	// race on account.json.
	accountMu.Lock()
	defer accountMu.Unlock()

	user, err := loadACMEUser(req.AccountDir, req.Email)
	if err != nil {
		return nil, nil, err
	}

	client, err := newACMEClient(req, user)
	if err != nil {
		return nil, nil, err
	}

	if user.reg != nil {
		return client, user, nil // existing account: reuse it, never re-register
	}

	reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		return nil, nil, fmt.Errorf("ACME account registration failed: %w", err)
	}
	user.reg = reg
	if err := saveACMERegistration(req.AccountDir, reg); err != nil {
		return nil, nil, err
	}
	return client, user, nil
}

// newACMEClient builds a lego client for the requested CA. The user's stored
// registration (if any) determines whether requests are signed with a KID.
func newACMEClient(req IssueRequest, user *acmeUser) (*lego.Client, error) {
	config := lego.NewConfig(user)
	config.CADirURL = caProduction
	if req.Staging {
		config.CADirURL = caStaging
	}
	if req.cadirURL != "" {
		config.CADirURL = req.cadirURL
	}
	config.Certificate.KeyType = certcrypto.EC256
	config.UserAgent = "cert-tool/" + buildinfo.Version
	if req.httpClient != nil {
		config.HTTPClient = req.httpClient
	}

	client, err := lego.NewClient(config)
	if err != nil {
		return nil, fmt.Errorf("cannot create ACME client: %w", err)
	}
	return client, nil
}

// ==========================================
// ACME account storage
// ==========================================

// loadACMEUser loads (or creates) the ACME account key and registration.
// An empty e-mail is allowed: the account is simply registered without a
// contact address (the ACME CA cannot send expiry reminders then).
func loadACMEUser(dir, email string) (*acmeUser, error) {
	if err := sysutil.EnsureDir(dir, 0700); err != nil {
		return nil, err
	}

	key, err := LoadOrCreateAccountKey(dir)
	if err != nil {
		return nil, err
	}

	user := &acmeUser{email: email, key: key}
	user.reg = loadACMERegistration(dir)
	return user, nil
}

// LoadOrCreateAccountKey reads the account key, creating an ECDSA P-256 key on
// first use. The key identifies the ACME account — losing it loses the account.
func LoadOrCreateAccountKey(dir string) (crypto.PrivateKey, error) {
	keyPath := filepath.Join(dir, AccountKeyFile)

	if data, err := sysutil.ReadFilePrivileged(keyPath); err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("cannot decode account key %s", keyPath)
		}
		if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			return key.(crypto.PrivateKey), nil
		}
		if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
			return key, nil
		}
		return nil, fmt.Errorf("cannot parse account key %s", keyPath)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	pemData := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := sysutil.WritePrivilegedFile(keyPath, pemData, 0600); err != nil {
		return nil, fmt.Errorf("cannot store account key: %w", err)
	}
	return key, nil
}

func loadACMERegistration(dir string) *registration.Resource {
	data, err := sysutil.ReadFilePrivileged(filepath.Join(dir, accountRegFile))
	if err != nil {
		return nil
	}
	reg := &registration.Resource{}
	if err := json.Unmarshal(data, reg); err != nil {
		return nil
	}
	if reg.URI == "" {
		return nil
	}
	return reg
}

func saveACMERegistration(dir string, reg *registration.Resource) error {
	data, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		return err
	}
	return sysutil.WritePrivilegedFile(filepath.Join(dir, accountRegFile), data, 0600)
}

// ==========================================
// HTTP-01 webroot provider
// ==========================================

// webrootProvider serves ACME HTTP-01 challenges from a shared webroot that is
// already exposed by nginx on port 80, so issuance never needs a free port and
// never disturbs running sites.
type webrootProvider struct {
	root string
}

func newWebrootProvider(root string) challenge.Provider {
	return &webrootProvider{root: root}
}

func (w *webrootProvider) challengePath(token string) string {
	return filepath.Join(w.root, ".well-known", "acme-challenge", token)
}

func (w *webrootProvider) Present(domain, token, keyAuth string) error {
	if err := sysutil.EnsureDir(filepath.Dir(w.challengePath(token)), 0755); err != nil {
		return err
	}
	return sysutil.WritePrivilegedFile(w.challengePath(token), []byte(keyAuth), 0644)
}

func (w *webrootProvider) CleanUp(domain, token, keyAuth string) error {
	_ = sysutil.RemovePrivilegedFile(w.challengePath(token))
	return nil
}

func (w *webrootProvider) Timeout() (time.Duration, time.Duration) {
	return 60 * time.Second, 2 * time.Second
}

// RevokeCertificate asks the ACME CA to revoke the given certificate. It is
// used on a best-effort basis when a site is removed.
func RevokeCertificate(certPEM []byte, staging bool, accountDir, email string) error {
	req := IssueRequest{
		Email:      email,
		AccountDir: accountDir,
		Staging:    staging,
	}
	client, _, err := ensureACMEAccount(req)
	if err != nil {
		return err
	}
	if err := client.Certificate.Revoke(certPEM); err != nil {
		return fmt.Errorf("ACME revocation failed: %w", err)
	}
	return nil
}

// ==========================================
// Certificate metadata & inspection
// ==========================================

// CertMeta is stored next to each certificate so that unattended renewal knows
// exactly how the certificate was obtained.
type CertMeta struct {
	Domain      string    `json:"domain"`
	SANs        []string  `json:"sans,omitempty"`
	DNSProvider string    `json:"dns_provider,omitempty"` // empty = HTTP-01
	Staging     bool      `json:"staging,omitempty"`
	IssuedAt    time.Time `json:"issued_at"`
	CertURL     string    `json:"cert_url,omitempty"`
	// ReusedFrom is set when this site reuses a wildcard certificate instead
	// of owning its own certificate; renewal is handled by that certificate.
	ReusedFrom string `json:"reused_from,omitempty"`
}

func MetaPath(certDir, domain string) string {
	return filepath.Join(certDir, nginx.CertBaseName(domain)+".meta.json")
}

func LoadCertMeta(certDir, domain string) *CertMeta {
	data, err := sysutil.ReadFilePrivileged(MetaPath(certDir, domain))
	if err != nil {
		return nil
	}
	meta := &CertMeta{}
	if err := json.Unmarshal(data, meta); err != nil {
		return nil
	}
	return meta
}

func SaveCertMeta(certDir string, meta *CertMeta) error {
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return sysutil.WritePrivilegedFile(MetaPath(certDir, meta.Domain), data, 0644)
}

// CertNotAfter returns the expiry time of a stored certificate.
func CertNotAfter(certPath string) (*time.Time, error) {
	data, err := sysutil.ReadFilePrivileged(certPath)
	if err != nil {
		return nil, err
	}
	return CertPEMExpiry(data)
}

// CertPEMExpiry parses the first certificate in a PEM bundle.
func CertPEMExpiry(pemData []byte) (*time.Time, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, fmt.Errorf("no PEM data found")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	notAfter := cert.NotAfter
	return &notAfter, nil
}
