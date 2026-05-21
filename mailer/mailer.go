// Package mailer provides SMTP email sending functionality.
package mailer

// Mailer sends emails via SMTP using an authorization/app password.
type Mailer interface {
	Send(from, to, subject, htmlBody string) error
}
