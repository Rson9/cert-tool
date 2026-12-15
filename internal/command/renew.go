package command

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Rson9/cert-tool/internal/acme"
	"github.com/Rson9/cert-tool/internal/config"
	"github.com/Rson9/cert-tool/internal/site"
	"github.com/Rson9/cert-tool/internal/sysutil"
	"github.com/Rson9/cert-tool/internal/ui"
)

// ==========================================
// Unattended renewal: cert renew
// ==========================================

// renewalJob describes one certificate that is due for renewal.
type renewalJob struct {
	meta   *acme.CertMeta
	expiry time.Time
	result site.ProvisionResult

	certPath, keyPath, metaPath string
	oldCert, oldKey, oldMeta    []byte
	certExisted, keyExisted     bool
	metaExisted                 bool
	wrote                       bool
}

// HandleRenew renews every managed certificate that is due. It is designed to
// run unattended from cron and is idempotent: certificates that are not close
// to expiry are left untouched unless --force is given.
func HandleRenew(args []string, cfg *config.Config) {
	days := 30
	force := false
	quiet := false

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--days":
			if i+1 < len(args) {
				fmt.Sscanf(args[i+1], "%d", &days)
				i++
			}
		case strings.HasPrefix(arg, "--days="):
			fmt.Sscanf(arg[strings.Index(arg, "=")+1:], "%d", &days)
		case arg == "--force":
			force = true
		case arg == "--quiet" || arg == "-q":
			quiet = true
		}
	}
	if days < 1 {
		days = 30
	}

	if !quiet {
		fmt.Printf("%s (renewing certificates that expire within %d days)\n", ui.Yellow(ui.Bold("Certificate renewal")), days)
	}

	jobs := collectRenewals(cfg, days, force)
	if len(jobs) == 0 {
		if !quiet {
			fmt.Println(ui.Green("✅ All certificates are up to date."))
		}
		return
	}

	fmt.Printf("Renewing %d certificate(s) with %d worker(s)...\n", len(jobs), currentWorkers())
	sem := make(chan struct{}, currentWorkers())
	var wg sync.WaitGroup

	for i := range jobs {
		wg.Add(1)
		go func(job *renewalJob) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			fmt.Printf("   [%s] renewing (expires %s)...\n", job.meta.Domain, job.expiry.Format("2006-01-02"))
			resource, err := acme.ObtainCertificate(acme.IssueRequest{
				Domains:     append([]string{job.meta.Domain}, job.meta.SANs...),
				DNSProvider: job.meta.DNSProvider,
				WebrootDir:  cfg.WebrootDir,
				Email:       cfg.Email,
				AccountDir:  acme.DefaultAccountDir,
				Staging:     job.meta.Staging,
			})
			if err != nil {
				job.result = site.ProvisionResult{Domain: job.meta.Domain, Err: err}
				return
			}

			// Snapshot the previous files so a failed write or nginx test can
			// restore a working certificate pair.
			job.snapshot(cfg)
			if err := sysutil.WritePrivilegedFile(job.keyPath, resource.PrivateKey, 0600); err != nil {
				job.restore()
				job.result = site.ProvisionResult{Domain: job.meta.Domain, Err: err}
				return
			}
			if err := sysutil.WritePrivilegedFile(job.certPath, resource.Certificate, 0644); err != nil {
				job.restore()
				job.result = site.ProvisionResult{Domain: job.meta.Domain, Err: err}
				return
			}
			job.wrote = true
			job.meta.IssuedAt = time.Now().UTC()
			job.meta.CertURL = resource.CertURL
			_ = acme.SaveCertMeta(cfg.CertDir, job.meta)

			job.result = site.ProvisionResult{Domain: job.meta.Domain, Action: "renewed"}
			if expiry, err := acme.CertPEMExpiry(resource.Certificate); err == nil {
				job.result.Expiry = expiry.UTC().Format("2006-01-02")
			}
		}(&jobs[i])
	}
	wg.Wait()

	// Validate nginx with all renewed certificates in place before reloading.
	// If the configuration is broken, restore every renewed pair so the server
	// keeps serving the previous working certificates.
	var renewed []*renewalJob
	for i := range jobs {
		if jobs[i].wrote {
			renewed = append(renewed, &jobs[i])
		}
	}
	if len(renewed) > 0 {
		if err := testNginxConfig(); err != nil {
			for _, job := range renewed {
				job.restore()
				job.wrote = false
				job.result = site.ProvisionResult{Domain: job.meta.Domain, Err: err}
			}
		} else if err := sysutil.ReloadNginx(); err != nil {
			fmt.Printf("%s nginx reload failed: %v\n", ui.Yellow("Warning:"), err)
		}
	}

	failures := 0
	for _, job := range jobs {
		if job.result.Err != nil {
			failures++
			fmt.Printf("   %s %s: %v\n", ui.Red("✗"), job.meta.Domain, job.result.Err)
		} else {
			fmt.Printf("   %s %s: renewed, valid until %s\n", ui.Green("✓"), job.meta.Domain, job.result.Expiry)
		}
	}

	if failures > 0 {
		fmt.Printf("%s renewal finished with %d failure(s)\n", ui.Red(ui.Bold("❌")), failures)
		os.Exit(1)
	}
	if !quiet {
		fmt.Println(ui.Green(ui.Bold("✅ Renewal complete.")))
	}
}

func testNginxConfig() error {
	nginxBin, err := sysutil.FindNginx()
	if err != nil {
		return err
	}
	if out, err := sysutil.RunPrivilegedOutput(nginxBin, "-t"); err != nil {
		return fmt.Errorf("nginx config test failed: %v\n%s", err, out)
	}
	return nil
}

// snapshot records the current certificate, key and metadata contents.
func (job *renewalJob) snapshot(cfg *config.Config) {
	job.certPath, job.keyPath = site.CertFilePaths(cfg.CertDir, job.meta.Domain)
	job.metaPath = acme.MetaPath(cfg.CertDir, job.meta.Domain)
	job.oldCert, job.certExisted = readIfExists(job.certPath)
	job.oldKey, job.keyExisted = readIfExists(job.keyPath)
	job.oldMeta, job.metaExisted = readIfExists(job.metaPath)
}

// restore puts back the files captured by snapshot.
func (job *renewalJob) restore() {
	restoreFile(job.certPath, job.oldCert, job.certExisted, 0644)
	restoreFile(job.keyPath, job.oldKey, job.keyExisted, 0600)
	restoreFile(job.metaPath, job.oldMeta, job.metaExisted, 0644)
}

func readIfExists(path string) ([]byte, bool) {
	if _, err := os.Stat(path); err != nil {
		return nil, false
	}
	data, err := sysutil.ReadFilePrivileged(path)
	if err != nil {
		return nil, false
	}
	return data, true
}

func restoreFile(path string, data []byte, existed bool, mode os.FileMode) {
	if existed {
		_ = sysutil.WritePrivilegedFile(path, data, mode)
	} else {
		_ = sysutil.RemovePrivilegedFile(path)
	}
}

// collectRenewals lists certificates that are due for renewal.
func collectRenewals(cfg *config.Config, days int, force bool) []renewalJob {
	entries, err := os.ReadDir(cfg.CertDir)
	if err != nil {
		return nil
	}

	var jobs []renewalJob
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".meta.json") {
			continue
		}
		domain := strings.TrimSuffix(entry.Name(), ".meta.json")
		meta := acme.LoadCertMeta(cfg.CertDir, domain)
		if meta == nil || meta.ReusedFrom != "" {
			continue
		}

		certPath, _ := site.CertFilePaths(cfg.CertDir, meta.Domain)
		expiry, err := acme.CertNotAfter(certPath)
		if err != nil {
			// Metadata without a readable certificate: always re-issue.
			jobs = append(jobs, renewalJob{meta: meta})
			continue
		}

		remaining := time.Until(*expiry)
		if force || remaining <= time.Duration(days)*24*time.Hour {
			jobs = append(jobs, renewalJob{meta: meta, expiry: *expiry})
		}
	}
	return jobs
}

// ==========================================
// Renewal cron job (via /etc/cron.d)
// ==========================================

const renewalCronPath = "/etc/cron.d/cert-tool"

// installRenewalCron installs a daily cron job that runs "cert renew". Using
// /etc/cron.d (instead of editing crontabs) keeps the job visible, isolated
// and impossible to clobber with other cron entries.
// cronBinaryPath prefers the installed binary so the cron job keeps working
// even when init/add was invoked from a temporary build path.
func cronBinaryPath() string {
	const installed = "/usr/local/bin/cert"
	if info, err := os.Stat(installed); err == nil && !info.IsDir() {
		return installed
	}
	return sysutil.BinaryPath()
}

func installRenewalCron() error {
	binaryPath := cronBinaryPath()
	content := fmt.Sprintf(`# Managed by cert-tool — daily certificate renewal.
# Certificates that are not within 30 days of expiry are skipped,
# so this job is safe to run as often as you like.
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
MAILTO=""

17 3 * * * root %s renew --quiet >> /var/log/cert-tool-renew.log 2>&1
`, binaryPath)
	return sysutil.WritePrivilegedFile(renewalCronPath, []byte(content), 0644)
}
