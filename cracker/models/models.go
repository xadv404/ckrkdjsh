package models

import "time"

// ScrapingResult holds all found credentials for a URL
type ScrapingResult struct {
	ID                 string
	Url                string
	Path               string
	ScriptUrl          string
	AKIA               string
	SecretKey          string
	Region             string
	SendGridApiKey     string
	EmailSmtpApiKey    string
	PostmarkApiKey     string
	SparkpostApiKey    string
	BrevoApiKey        string
	BrevoStatus        string
	BrevoQuota         string
	BrevoFrom          string
	SendGridStatus     string
	SendGridQuota      string
	SendGridFrom       string
	AwsPermissions     string
	AwsStatus          string
	AwsQuotaInfo       string
	SmtpStatus         string
	SmtpWorkingPort    string
	TwilioAccountSid   string
	TwilioAuthToken    string
	TwilioEncoded      string
	MailgunApiKey      string
	MailgunDomain      string
	SmtpMailHost       string
	SmtpMailPort       string
	SmtpMailUsername   string
	SmtpMailPassword   string
	SmtpMailFrom       string
	SmtpMailFromName   string
	SmtpMailEncryption string
	SmtpQuotaInfo      string
	StripeSecretKey    string
	StripePublishableKey string
	StripeStatus       string
	StripeBalance      string
	StripeCurrency     string
	StripeCountry      string
	StripeBusinessName string
	TencentAccessKey   string
	AliyunAccessKeyId  string
	AliyunAccessKeySecret string
	XSMTPApiKey        string
	MandrillAppApiKey  string
	MailersendApiKey   string
	NewMailgunApiKey   string
	GitHubAccessToken  string
	DiscoveredAt       time.Time
	Timestamp          time.Time
	DiscoveryDate      time.Time
}

func (r *ScrapingResult) HasCredentials() bool {
	if (r.AKIA == "" || r.SecretKey == "") &&
		r.BrevoApiKey == "" &&
		r.SendGridApiKey == "" &&
		r.PostmarkApiKey == "" &&
		r.SparkpostApiKey == "" &&
		(r.TwilioAccountSid == "" || r.TwilioAuthToken == "") &&
		r.MailgunApiKey == "" &&
		r.EmailSmtpApiKey == "" &&
		r.SmtpMailHost == "" &&
		r.StripeSecretKey == "" &&
		r.TencentAccessKey == "" &&
		(r.AliyunAccessKeyId == "" || r.AliyunAccessKeySecret == "") &&
		r.XSMTPApiKey == "" &&
		r.MandrillAppApiKey == "" &&
		r.MailersendApiKey == "" &&
		r.NewMailgunApiKey == "" &&
		r.GitHubAccessToken == "" {
		return r.TwilioEncoded != ""
	}
	return true
}

// Config structures (mirroring appsettings.json)
type KeyFinderOptions struct {
	BotToken           string   `json:"BotToken"`
	StatsChannelId     string   `json:"StatsChannelId"`
	ValidHitsChannelId string   `json:"ValidHitsChannelId"`
	InvalidHitsChannelId string `json:"InvalidHitsChannelId"`
	MaxConcurrentTasks int      `json:"MaxConcurrentTasks"`
	HttpTimeoutSeconds int      `json:"HttpTimeoutSeconds"`
	PartCount          int      `json:"PartCount"`
	RegionsToSearch    []string `json:"RegionsToSearch"`
	SecretKeywords     []string `json:"SecretKeywords"`
	PathsToCheck       []string `json:"PathsToCheck"`
	React2ShellPaths   []string `json:"React2ShellPaths"`
	// Runtime options (from CLI)
	Mode        string
	EnablePaths bool
	EnableJS    bool
	EnableGIT   bool
	EnableRCE   bool
}

type SendGridOptions struct {
	ApiKeyPatterns []string `json:"ApiKeyPatterns"`
}

type PostmarkOptions struct {
	ApiKeyPatterns []string `json:"ApiKeyPatterns"`
}

type BrevoOptions struct {
	ApiKeyPatterns []string `json:"ApiKeyPatterns"`
}

type AwsOptions struct {
	Regions []string `json:"Regions"`
}

type TwilioOptions struct {
	AccountSidPatterns []string `json:"AccountSidPatterns"`
	AuthTokenPatterns  []string `json:"AuthTokenPatterns"`
}

type MailgunOptions struct {
	ApiKeyPatterns  []string `json:"ApiKeyPatterns"`
	DomainPatterns  []string `json:"DomainPatterns"`
}

type SmtpOptions struct {
	MailHostPatterns     []string `json:"MailHostPatterns"`
	MailUsernamePatterns []string `json:"MailUsernamePatterns"`
	MailPasswordPatterns []string `json:"MailPasswordPatterns"`
	MailFromPatterns     []string `json:"MailFromPatterns"`
}

type EmailSmtpOptions struct {
	ApiKeyPatterns []string `json:"ApiKeyPatterns"`
}

type AwsSnsOptions struct {
	ApiKeyPatterns []string `json:"ApiKeyPatterns"`
}

type SparkpostOptions struct {
	ApiKeyPatterns []string `json:"ApiKeyPatterns"`
}

type StripeOptions struct {
	SecretKeyPatterns      []string `json:"SecretKeyPatterns"`
	PublishableKeyPatterns []string `json:"PublishableKeyPatterns"`
}

type CloudapiOptions struct {
	ApiKeyPatterns []string `json:"ApiKeyPatterns"`
}

type TencentOptions struct {
	AccessKeyPatterns []string `json:"AccessKeyPatterns"`
}

type AliyunOptions struct {
	AccessKeyIdPatterns     []string `json:"AccessKeyIdPatterns"`
	AccessKeySecretPatterns []string `json:"AccessKeySecretPatterns"`
}

type XSMTPOptions struct {
	ApiKeyPatterns []string `json:"ApiKeyPatterns"`
}

type MandrillAppOptions struct {
	ApiKeyPatterns []string `json:"ApiKeyPatterns"`
}

type MailersendOptions struct {
	ApiKeyPatterns []string `json:"ApiKeyPatterns"`
}

type NewMailgunOptions struct {
	ApiKeyPatterns []string `json:"ApiKeyPatterns"`
}

type GitHubOptions struct {
	AccessTokenPatterns []string `json:"AccessTokenPatterns"`
}

type AppSettings struct {
	KeyFinder    KeyFinderOptions   `json:"KeyFinder"`
	SendGrid     SendGridOptions    `json:"SendGrid"`
	Postmark     PostmarkOptions    `json:"Postmark"`
	Brevo        BrevoOptions       `json:"Brevo"`
	AWS          AwsOptions         `json:"AWS"`
	Twilio       TwilioOptions      `json:"Twilio"`
	Mailgun      MailgunOptions     `json:"Mailgun"`
	SMTP         SmtpOptions        `json:"SMTP"`
	EmailSmtp    EmailSmtpOptions   `json:"EmailSmtp"`
	AWS_SNS      AwsSnsOptions      `json:"AWS_SNS"`
	Sparkpost    SparkpostOptions   `json:"Sparkpost"`
	Stripe       StripeOptions      `json:"Stripe"`
	Cloudapi     CloudapiOptions    `json:"Cloudapi"`
	Tencent      TencentOptions     `json:"Tencent"`
	Aliyun       AliyunOptions      `json:"Aliyun"`
	XSMTP        XSMTPOptions       `json:"XSMTP"`
	MandrillApp  MandrillAppOptions `json:"MandrillApp"`
	Mailersend   MailersendOptions  `json:"Mailersend"`
	NewMailgun   NewMailgunOptions  `json:"NewMailgun"`
	GitHub       GitHubOptions      `json:"GitHub"`
}

// RealtimeStats for JSON output
type RealtimeStats struct {
	TotalUrls              int     `json:"totalUrls"`
	ProcessedUrls          int     `json:"processedUrls"`
	Hits                   int     `json:"hits"`
	AwsHits                int     `json:"awsHits"`
	SendGridHits           int     `json:"sendGridHits"`
	SparkpostHits          int     `json:"sparkpostHits"`
	TwilioHits             int     `json:"twilioHits"`
	BrevoHits              int     `json:"brevoHits"`
	SmtpHits               int     `json:"smtpHits"`
	MailgunHits            int     `json:"mailgunHits"`
	MailchimpHits          int     `json:"mailchimpHits"`
	PostmarkHits           int     `json:"postmarkHits"`
	StripeHits             int     `json:"stripeHits"`
	SendinblueHits         int     `json:"sendinblueHits"`
	OtherHits              int     `json:"otherHits"`
	StartTime              string  `json:"startTime"`
	Eta                    string  `json:"eta"`
	IsRunning              bool    `json:"isRunning"`
	CpuUsage               float64 `json:"cpuUsage"`
	RamUsage               float64 `json:"ramUsage"`
	UrlsPerSecond          int     `json:"urlsPerSecond"`
	HttpsRequestsPerSecond int     `json:"httpsRequestsPerSecond"`
	LastUpdate             string  `json:"lastUpdate"`
}

// HitStats for JSON output
type HitStats struct {
	TotalValid   int `json:"totalValid"`
	TotalInvalid int `json:"totalInvalid"`
	Total        int `json:"total"`
}

// WebHit for JSON output
type WebHit struct {
	ID          string                 `json:"id"`
	Url         string                 `json:"url"`
	Path        string                 `json:"path"`
	DiscoveredAt string               `json:"discoveredAt"`
	Services    []string               `json:"services"`
	Credentials map[string]interface{} `json:"credentials"`
	Status      string                 `json:"status"`
	IsNew       bool                   `json:"isNew"`
}

// HitsData for JSON output
type HitsData struct {
	Hits       []WebHit `json:"hits"`
	Stats      HitStats `json:"stats"`
	LastUpdate string   `json:"lastUpdate"`
}

// ScanStatistics for Telegram
type ScanStatistics struct {
	CurrentFileName string
	ProcessedUrls   int
	RemainingUrls   int
	ElapsedTime     time.Duration
	TotalHits       int
	AwsHits         int
	SendGridHits    int
	BrevoHits       int
	SmtpHits        int
	TwilioHits      int
	MailgunHits     int
	PostmarkHits    int
	SparkpostHits   int
	StripeHits      int
	CpuUsage        float64
	Cpm             float64
	StartTime       time.Time
}
