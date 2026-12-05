package detectors

import (
	"bytes"
	"regexp"

	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/detect/pattern"
)

// secret builds a spec for a token with a distinctive prefix. Such tokens are
// precise on their own, so the base confidence is high.
func secret(id detect.ID, re string, anchors ...string) pattern.Spec {
	return pattern.Spec{
		ID:          id,
		Category:    detect.CategorySecret,
		Pattern:     re,
		Group:       1,
		Anchors:     anchors,
		Validate:    notPlaceholder,
		MinEntropy:  3.0,
		Hint:        hint("key", "token", "secret", "credential", "password", "auth"),
		Base:        0.8,
		TokenScoped: true,
	}
}

var connPassword = regexp.MustCompile(`://[^\s:/@]+:([^\s@/]+)@`)

// realConnPassword rejects connection strings whose password is a
// placeholder such as "password", "${DB_PASS}" or "****".
func realConnPassword(m []byte) bool {
	sub := connPassword.FindSubmatch(m)
	if sub == nil {
		return false
	}
	pw := bytes.ToLower(sub[1])
	switch string(pw) {
	case "password", "pass", "passwd", "secret", "pwd", "root", "admin", "user", "postgres":
		return false
	}
	return notPlaceholder(sub[1])
}

func secretSpecs() []pattern.Spec {
	specs := []pattern.Spec{
		secret("secret.aws_access_key_id", `\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b`, "AKIA", "ASIA", "ABIA", "ACCA"),
		secret("secret.github_token", `\b(gh[pousr]_[A-Za-z0-9]{36,255})\b`, "ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
		secret("secret.github_fine_grained_token", `\b(github_pat_[A-Za-z0-9_]{82})\b`, "github_pat_"),
		secret("secret.gitlab_token", `\b(glpat-[A-Za-z0-9_-]{20,})\b`, "glpat-"),
		secret("secret.slack_token", `\b(xox[abposr]-[A-Za-z0-9-]{10,72})\b`, "xoxa-", "xoxb-", "xoxp-", "xoxo-", "xoxs-", "xoxr-"),
		secret("secret.slack_webhook", `(https://hooks\.slack\.com/services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{20,32})`, "hooks.slack.com"),
		secret("secret.stripe_live_key", `\b((?:sk|rk)_live_[A-Za-z0-9]{20,99})\b`, "sk_live_", "rk_live_"),
		secret("secret.google_api_key", `\b(AIza[0-9A-Za-z_-]{35})`, "AIza"),
		secret("secret.jwt", `\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,})`, "eyJ"),
		secret("secret.openai_api_key", `\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,200}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})`, "sk-proj-", "sk-svcacct-", "sk-admin-", "T3BlbkFJ"),
		secret("secret.anthropic_api_key", `\b(sk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{80,120})`, "sk-ant-"),
		secret("secret.sendgrid_api_key", `\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})`, "SG."),
		secret("secret.npm_token", `\b(npm_[A-Za-z0-9]{36})\b`, "npm_"),
		secret("secret.pypi_token", `\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})`, "pypi-AgEIcHlwaS5vcmc"),
		secret("secret.azure_storage_key", `AccountKey=([A-Za-z0-9+/]{86}==)`, "AccountKey="),
		secret("secret.vault_token", `\b(hvs\.[A-Za-z0-9_-]{24,})`, "hvs."),
		secret("secret.shopify_token", `\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b`, "shpat_", "shpca_", "shppa_", "shpss_"),
		secret("secret.telegram_bot_token", `\b(\d{8,10}:AA[A-Za-z0-9_-]{33})`, ":AA"),
		secret("secret.square_token", `\b(sq0(?:atp|csp)-[A-Za-z0-9_-]{22,43})`, "sq0atp-", "sq0csp-"),
		secret("secret.huggingface_token", `\b(hf_[A-Za-z]{34})\b`, "hf_"),
		secret("secret.digitalocean_token", `\b(do[opr]_v1_[a-f0-9]{64})\b`, "dop_v1_", "doo_v1_", "dor_v1_"),
	}

	// The specs below need nearby words or a field name to be precise.
	twilio := secret("secret.twilio_api_key", `\b(SK[0-9a-f]{32})\b`, "SK")
	twilio.Hint = hint("twilio")
	twilio.RequireSupport = true

	mailgun := secret("secret.mailgun_api_key", `\b(key-[0-9a-f]{32})\b`, "key-")
	mailgun.Hint = hint("mailgun")
	mailgun.RequireSupport = true

	awsSecret := secret("secret.aws_secret_access_key",
		`(?i)(?:aws_secret_access_key|aws_secret_key|secret_access_key|secretaccesskey)["']?\s*[:=]\s*["']?([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+]|$)`,
		"secret_access_key", "aws_secret_key", "secretaccesskey")
	awsSecret.MinEntropy = 3.5
	awsSecret.TokenScoped = false // the key name and value may be apart
	awsSecret.LineScoped = true

	privateKey := pattern.Spec{
		ID:       "secret.private_key",
		Category: detect.CategorySecret,
		Pattern:  `(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]{32,}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----)`,
		Group:    1,
		Anchors:  []string{"PRIVATE KEY"},
		Validate: notPlaceholder,
		Hint:     hint("key"),
		Base:     0.9,
	}

	conn := pattern.Spec{
		ID:          "secret.connection_string",
		Category:    detect.CategorySecret,
		Pattern:     `\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver)://[^\s:/@"']+:[^\s@/"']{3,}@[^\s/"']+)`,
		Group:       1,
		Anchors:     []string{"://"},
		Validate:    realConnPassword,
		Hint:        hint("database", "db", "dsn", "url", "connection"),
		Base:        0.8,
		TokenScoped: true,
	}

	generic := pattern.Spec{
		ID:       "secret.generic_assignment",
		Category: detect.CategorySecret,
		Pattern:  `(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)["']?\s*[:=]\s*["']([^"'\s]{8,128})["']`,
		Group:    1,
		Anchors: []string{"password", "passwd", "pwd", "secret", "api_key", "apikey", "api-key",
			"access_token", "access-token", "accesstoken", "auth_token", "auth-token", "authtoken"},
		Validate:   notPlaceholder,
		MinEntropy: 3.0,
		Hint:       hint(),
		Base:       0.55,
		LineScoped: true,
	}

	return append(specs, twilio, mailgun, awsSecret, privateKey, conn, generic)
}
