package acme

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Rson9/cert-tool/internal/config"
	"github.com/Rson9/cert-tool/internal/ui"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/providers/dns/alidns"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/providers/dns/dnspod"
	"github.com/go-acme/lego/v4/providers/dns/duckdns"
	"github.com/go-acme/lego/v4/providers/dns/route53"
	"github.com/go-acme/lego/v4/providers/dns/tencentcloud"
)

// DNSProviderInfo describes one supported DNS-01 provider.
type DNSProviderInfo struct {
	New         func() (challenge.Provider, error)
	Description string
	Credentials string   // environment variables the provider reads (human readable)
	EnvKeys     []string // environment variable names used for credential passthrough/storage
}

// DNSProviders maps the name used on the CLI / in the manifest to a lego DNS
// provider. Credentials are always passed through environment variables.
var DNSProviders = map[string]DNSProviderInfo{
	"cloudflare": {
		New:         providerFactory(cloudflare.NewDNSProvider),
		Description: "Cloudflare DNS",
		Credentials: "CLOUDFLARE_DNS_API_TOKEN",
		EnvKeys:     []string{"CLOUDFLARE_DNS_API_TOKEN", "CLOUDFLARE_DNS_API_KEY", "CLOUDFLARE_EMAIL"},
	},
	"alidns": {
		New:         providerFactory(alidns.NewDNSProvider),
		Description: "Alibaba Cloud DNS (阿里云)",
		Credentials: "ALICLOUD_ACCESS_KEY, ALICLOUD_SECRET_KEY",
		EnvKeys:     []string{"ALICLOUD_ACCESS_KEY", "ALICLOUD_SECRET_KEY", "ALICLOUD_REGION_ID"},
	},
	"dnspod": {
		New:         providerFactory(dnspod.NewDNSProvider),
		Description: "DNSPod (腾讯云 DNSPod)",
		Credentials: "DNSPOD_API_KEY",
		EnvKeys:     []string{"DNSPOD_API_KEY"},
	},
	"tencentcloud": {
		New:         providerFactory(tencentcloud.NewDNSProvider),
		Description: "Tencent Cloud DNS (腾讯云)",
		Credentials: "TENCENTCLOUD_SECRET_ID, TENCENTCLOUD_SECRET_KEY",
		EnvKeys:     []string{"TENCENTCLOUD_SECRET_ID", "TENCENTCLOUD_SECRET_KEY", "TENCENTCLOUD_REGION"},
	},
	"duckdns": {
		New:         providerFactory(duckdns.NewDNSProvider),
		Description: "DuckDNS",
		Credentials: "DUCKDNS_TOKEN",
		EnvKeys:     []string{"DUCKDNS_TOKEN"},
	},
	"route53": {
		New:         providerFactory(route53.NewDNSProvider),
		Description: "AWS Route 53",
		Credentials: "AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY",
		EnvKeys:     []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE", "AWS_HOSTED_ZONE_ID"},
	},
	"manual": {
		New:         newManualDNSProvider,
		Description: "Any provider — prints the TXT record and waits for you",
		Credentials: "(none — interactive)",
	},
}

// providerFactory adapts a concrete lego provider constructor to the generic factory.
func providerFactory[T challenge.Provider](construct func() (T, error)) func() (challenge.Provider, error) {
	return func() (challenge.Provider, error) {
		p, err := construct()
		if err != nil {
			return nil, err
		}
		return p, nil
	}
}

// DNSProviderNames returns the supported provider names in sorted order.
func DNSProviderNames() []string {
	names := make([]string, 0, len(DNSProviders))
	for name := range DNSProviders {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// NewDNSProvider builds the named DNS-01 provider.
func NewDNSProvider(name string) (challenge.Provider, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	info, ok := DNSProviders[key]
	if !ok {
		return nil, fmt.Errorf("unknown DNS provider %q (supported: %s)", name, strings.Join(DNSProviderNames(), ", "))
	}
	return info.New()
}

// CredentialEnvKeys returns every environment variable name any DNS provider
// may read. It is used to pass credentials through sudo and to persist them
// for unattended renewal.
func CredentialEnvKeys() []string {
	seen := map[string]bool{}
	for _, info := range DNSProviders {
		for _, key := range info.EnvKeys {
			seen[key] = true
		}
	}
	keys := make([]string, 0, len(seen))
	for key := range seen {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// SaveProviderCredentials snapshots the credentials currently present in the
// environment for the given provider so cron renewal can reuse them.
func SaveProviderCredentials(name string) error {
	info, ok := DNSProviders[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return nil
	}
	values := map[string]string{}
	for _, key := range info.EnvKeys {
		if value := os.Getenv(key); value != "" {
			values[key] = value
		}
	}
	if len(values) == 0 {
		return nil
	}
	return config.SaveEnvValues(values)
}

// ==========================================
// manual DNS-01 provider (works with any DNS host)
// ==========================================

type manualDNSProvider struct {
	reader *bufio.Reader
}

func newManualDNSProvider() (challenge.Provider, error) {
	info, err := os.Stdin.Stat()
	if err != nil || (info.Mode()&os.ModeCharDevice) == 0 {
		return nil, fmt.Errorf(`the "manual" DNS provider is interactive and needs a terminal (it cannot renew unattended; use a provider with an API instead)`)
	}
	return &manualDNSProvider{reader: bufio.NewReader(os.Stdin)}, nil
}

// Present prints the TXT record the user has to create and waits for confirmation.
func (m *manualDNSProvider) Present(domain, token, keyAuth string) error {
	fqdn, value := dns01.GetRecord(domain, keyAuth)
	fmt.Println()
	fmt.Println(ui.Yellow(ui.Bold("Manual DNS-01 challenge for " + domain)))
	fmt.Println("Create this TXT record at your DNS provider:")
	fmt.Printf("    name : %s\n", ui.Cyan(fqdn))
	fmt.Printf("    value: %s\n", ui.Cyan(value))
	fmt.Println()
	fmt.Print("  Press Enter once the record exists and has propagated...")
	if _, err := m.reader.ReadString('\n'); err != nil {
		return fmt.Errorf("waiting for confirmation failed: %w", err)
	}
	return nil
}

// CleanUp tells the user the record is no longer needed.
func (m *manualDNSProvider) CleanUp(domain, token, keyAuth string) error {
	fqdn, value := dns01.GetRecord(domain, keyAuth)
	fmt.Printf("  You can now delete the TXT record %s (value %s)\n", fqdn, value)
	return nil
}

// Timeout allows generous time for DNS propagation checks.
func (m *manualDNSProvider) Timeout() (time.Duration, time.Duration) {
	return 10 * time.Minute, 5 * time.Second
}
