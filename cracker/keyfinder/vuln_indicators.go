package keyfinder

// detectionIndicators are lightweight string indicators for "possible" secret/config exposure.
// They are used for detection-only (no secret values are extracted or routed).
var detectionIndicators = []string{
	// AWS-ish / generic secret patterns
	"akia",
	"secret_access_key",
	"aws_access_key_id",
	"aws_secret_access_key",
	"accessKeyId",
	"secretAccessKey",
	// Mail providers / SMTP
	"mail_password",
	"smtp_password",
	// Generic config
	"database_url",
	"process.env",
	// Next.js / RSC style indicators
	"__next_data__",
	"__rsc",
	"react server component",
	"react server components",
	"serverruntimeconfig",
	"runtimeconfig",
	"rsc",
	// JavaScript eval / require markers often used in server-side payloads
	"eval(",
	"function(",
	"require(",
	// Known credential markers used by this tool
	"sg.",
	"sendgrid",
	"xkeysib-",
	"sk_live_",
	"ghp_",
	"mailgun",
	"postmark",
	"stripe",
	"twilio",
}

