package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// The happy path must work with zero configuration: an empty e-mail is
// allowed (registered without a contact address).
func TestLoadACMEUserWithoutEmail(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "account")

	user, err := loadACMEUser(dir, "")
	if err != nil {
		t.Fatalf("loadACMEUser with empty e-mail should succeed: %v", err)
	}
	if user.GetPrivateKey() == nil {
		t.Fatal("account key was not created")
	}
	keyPath := filepath.Join(dir, AccountKeyFile)
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("account key file missing: %v", err)
	}

	// Second call reuses the same key.
	before, _ := os.ReadFile(keyPath)
	if _, err := loadACMEUser(dir, "admin@example.com"); err != nil {
		t.Fatalf("loadACMEUser second call failed: %v", err)
	}
	after, _ := os.ReadFile(keyPath)
	if string(before) != string(after) {
		t.Error("account key must not be regenerated on later runs")
	}
}

// TestACMEAccountRegisteredOnlyOnce is the regression test for
// https://github.com/Rson9/cert-tool/issues/1: retrying a certificate request
// (or renewing, or issuing a second certificate) must reuse the account that
// was saved by the first run instead of calling new-acct again. Re-registering
// signs with the account KID and Let's Encrypt rejects that with
// "No embedded JWK in JWS header".
func TestACMEAccountRegisteredOnlyOnce(t *testing.T) {
	server, mock := newMockACMEServer(t)
	accountDir := filepath.Join(t.TempDir(), "account")
	req := IssueRequest{
		Email:      "admin@example.com",
		AccountDir: accountDir,
		cadirURL:   server.URL + "/directory",
		httpClient: server.Client(),
	}

	// First run: no account on disk yet, so a registration happens and is
	// persisted. This mirrors the first "cert add" attempt, whose certificate
	// request may fail later (e.g. a broken HTTP-01 route) without losing the
	// account.
	first, user, err := ensureACMEAccount(req)
	if err != nil {
		t.Fatalf("first ensureACMEAccount: %v", err)
	}
	if first == nil || user.GetRegistration() == nil {
		t.Fatal("first call did not create a registration")
	}
	if got := mock.newAccountHits(); got != 1 {
		t.Fatalf("new-account calls after first run = %d, want 1", got)
	}
	if got := mock.jwkHits(); got != 1 {
		t.Fatalf("new-account requests with embedded JWK = %d, want 1", got)
	}
	if _, err := os.Stat(filepath.Join(accountDir, accountRegFile)); err != nil {
		t.Fatalf("registration file was not saved: %v", err)
	}

	// Retry / next certificate / renewal: the stored account must be reused.
	client, user, err := ensureACMEAccount(req)
	if err != nil {
		t.Fatalf("second ensureACMEAccount (retry) failed: %v", err)
	}
	if user.GetRegistration() == nil {
		t.Fatal("second call did not load the stored registration")
	}
	if got := mock.newAccountHits(); got != 1 {
		t.Fatalf("new-account calls after retry = %d, want 1 (account was re-registered)", got)
	}

	// The reused client must authenticate subsequent requests with the account
	// KID, which is what certificate orders and renewals rely on.
	if _, err := client.Registration.QueryRegistration(); err != nil {
		t.Fatalf("querying the reused account failed: %v", err)
	}
	if got := mock.kidHits(); got < 1 {
		t.Fatalf("reused-account requests signed with KID = %d, want >= 1", got)
	}

	// A third call (a consecutive certificate request) still must not register.
	if _, _, err := ensureACMEAccount(req); err != nil {
		t.Fatalf("third ensureACMEAccount failed: %v", err)
	}
	if got := mock.newAccountHits(); got != 1 {
		t.Fatalf("new-account calls after consecutive request = %d, want 1", got)
	}
}

// mockACMEServer is a minimal ACME directory that only implements the account
// endpoints. It records how new-account requests were authenticated so tests
// can assert the regression from issue #1: a new-account request must embed the
// JWK, and a reused account must be identified by its KID.
type mockACMEServer struct {
	mu              sync.Mutex
	newAccountCalls int
	jwkHeaders      int
	kidHeaders      int
}

func (m *mockACMEServer) newAccountHits() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.newAccountCalls
}

func (m *mockACMEServer) jwkHits() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.jwkHeaders
}

func (m *mockACMEServer) kidHits() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.kidHeaders
}

func newMockACMEServer(t *testing.T) (*httptest.Server, *mockACMEServer) {
	t.Helper()

	mock := &mockACMEServer{}
	mux := http.NewServeMux()

	mux.HandleFunc("/directory", func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		writeMockJSON(t, w, http.StatusOK, map[string]any{
			"newNonce":   base + "/nonce",
			"newAccount": base + "/new-acct",
			"newOrder":   base + "/new-order",
			"revokeCert": base + "/revoke-cert",
			"keyChange":  base + "/key-change",
			"meta":       map[string]any{},
		})
	})

	// lego fetches nonces with HEAD; ServeMux routes it here as well.
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/new-acct", func(w http.ResponseWriter, r *http.Request) {
		header, err := jwsProtectedHeader(r)
		if err != nil {
			t.Errorf("new-account: decode JWS header: %v", err)
			http.Error(w, "bad JWS", http.StatusBadRequest)
			return
		}

		mock.mu.Lock()
		mock.newAccountCalls++
		if _, ok := header["jwk"]; ok {
			mock.jwkHeaders++
		}
		_, hasKID := header["kid"]
		if hasKID {
			mock.kidHeaders++
		}
		mock.mu.Unlock()

		// Mirror Let's Encrypt: new-account requires an embedded JWK. This is
		// the exact failure the buggy unconditional Register call triggered.
		if hasKID {
			writeMockJSON(t, w, http.StatusBadRequest, map[string]any{
				"type":   "urn:ietf:params:acme:error:malformed",
				"detail": "Unable to validate JWS :: No embedded JWK in JWS header",
				"status": http.StatusBadRequest,
			})
			return
		}

		w.Header().Set("Location", "https://"+r.Host+"/acct/1")
		writeMockJSON(t, w, http.StatusCreated, map[string]any{"status": "valid"})
	})

	// POST-as-GET on the account resource, used by QueryRegistration.
	mux.HandleFunc("/acct/1", func(w http.ResponseWriter, r *http.Request) {
		header, err := jwsProtectedHeader(r)
		if err != nil {
			t.Errorf("account: decode JWS header: %v", err)
			http.Error(w, "bad JWS", http.StatusBadRequest)
			return
		}

		mock.mu.Lock()
		if _, ok := header["kid"]; ok {
			mock.kidHeaders++
		}
		mock.mu.Unlock()

		writeMockJSON(t, w, http.StatusOK, map[string]any{"status": "valid"})
	})

	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	return server, mock
}

// jwsProtectedHeader returns the decoded JWS protected header of an ACME POST.
func jwsProtectedHeader(r *http.Request) (map[string]any, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	var envelope struct {
		Protected string `json:"protected"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(envelope.Protected)
	if err != nil {
		return nil, err
	}
	header := map[string]any{}
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, err
	}
	return header, nil
}

func writeMockJSON(t *testing.T, w http.ResponseWriter, status int, body any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		t.Errorf("encode mock response: %v", err)
	}
}

// ---- certificate metadata / expiry ----

func TestCertPEMExpiry(t *testing.T) {
	pemData := generateTestCert(t, time.Now().Add(90*24*time.Hour))

	expiry, err := CertPEMExpiry(pemData)
	if err != nil {
		t.Fatalf("CertPEMExpiry failed: %v", err)
	}
	if time.Until(*expiry) <= 89*24*time.Hour {
		t.Errorf("parsed expiry %v is too far in the future", expiry)
	}

	if _, err := CertPEMExpiry([]byte("garbage")); err == nil {
		t.Error("CertPEMExpiry should fail on garbage input")
	}
}

func TestCertMetaRoundtrip(t *testing.T) {
	dir := t.TempDir()
	meta := &CertMeta{
		Domain:      "*.example.com",
		SANs:        []string{"www.example.com"},
		DNSProvider: "cloudflare",
		IssuedAt:    time.Now().UTC().Truncate(time.Second),
	}

	if err := SaveCertMeta(dir, meta); err != nil {
		t.Fatalf("SaveCertMeta failed: %v", err)
	}
	// The wildcard must round-trip through its filesystem-safe name.
	if _, err := os.Stat(MetaPath(dir, "_wildcard.example.com")); err != nil {
		t.Errorf("meta file not found under filesystem-safe name: %v", err)
	}

	loaded := LoadCertMeta(dir, meta.Domain)
	if loaded == nil {
		t.Fatal("LoadCertMeta returned nil")
	}
	if loaded.Domain != meta.Domain || loaded.DNSProvider != "cloudflare" {
		t.Errorf("meta round-trip mismatch: %+v", loaded)
	}
}

// generateTestCert creates a self-signed certificate PEM valid until notAfter.
func generateTestCert(t *testing.T, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
