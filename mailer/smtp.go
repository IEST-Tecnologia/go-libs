// Package mailer provides SMTP email sending functionality.
package mailer

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
)

type SMTPConfig struct {
	Host     string
	Port     string
	Username string
	Password string
}

// SMTPMailer sends emails via SMTP using an authorization/app password.
type SMTPMailer struct {
	host     string
	port     string
	username string
	password string
}

// New creates a new SMTPMailer from the given SMTP configuration.
func NewSMTPMailer(cfg *SMTPConfig) *SMTPMailer {
	return &SMTPMailer{
		host:     cfg.Host,
		port:     cfg.Port,
		username: cfg.Username,
		password: cfg.Password,
	}
}

// Send sends an HTML email from the given sender to the given recipient.
// `from` is used only in the email From header (may include display name).
// The SMTP envelope MAIL FROM always uses m.username (required by most providers).
func (m *SMTPMailer) Send(from, to, subject, htmlBody string) error {
	toAddr, err := envelopeAddress(to)
	if err != nil {
		return err
	}

	msg := []byte(buildMessage(from, to, subject, htmlBody))
	auth := smtp.PlainAuth("", m.username, m.password, m.host)
	addr := net.JoinHostPort(m.host, m.port)

	// Port 465 uses implicit TLS (SSL); all other ports use STARTTLS via smtp.SendMail.
	if m.port == "465" {
		return sendWithImplicitTLS(addr, m.host, auth, m.username, toAddr, msg)
	}
	return smtp.SendMail(addr, auth, m.username, []string{toAddr}, msg)
}

// envelopeAddress extracts the bare email address from a header value like
// "Display Name <addr@example.com>" or a plain "addr@example.com".
// It also strips surrounding quotes that some .env parsers may include.
func envelopeAddress(header string) (string, error) {
	header = strings.Trim(header, `"'`)
	addr, err := mail.ParseAddress(header)
	if err != nil {
		return "", fmt.Errorf("invalid address %q: %w", header, err)
	}
	return addr.Address, nil
}

// sendWithImplicitTLS dials a TLS connection directly (port 465 / SMTPS).
func sendWithImplicitTLS(addr, host string, auth smtp.Auth, from, to string, msg []byte) error {
	tlsConn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: host})
	if err != nil {
		return fmt.Errorf("tls dial: %w", err)
	}

	client, err := smtp.NewClient(tlsConn, host)
	if err != nil {
		tlsConn.Close()
		return fmt.Errorf("smtp client: %w", err)
	}
	defer client.Close()

	if err = client.Auth(auth); err != nil {
		return fmt.Errorf("smtp auth: %w", err)
	}
	if err = client.Mail(from); err != nil {
		return fmt.Errorf("smtp mail from: %w", err)
	}
	if err = client.Rcpt(to); err != nil {
		return fmt.Errorf("smtp rcpt to: %w", err)
	}

	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	if _, err = w.Write(msg); err != nil {
		return fmt.Errorf("smtp write: %w", err)
	}
	if err = w.Close(); err != nil {
		return fmt.Errorf("smtp close data: %w", err)
	}

	return client.Quit()
}

// buildMessage assembles the raw MIME email bytes.
func buildMessage(from, to, subject, htmlBody string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "From: %s\r\n", from)
	fmt.Fprintf(&sb, "To: %s\r\n", to)
	fmt.Fprintf(&sb, "Subject: %s\r\n", subject)
	fmt.Fprintf(&sb, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&sb, "Content-Type: text/html; charset=\"UTF-8\"\r\n")
	fmt.Fprintf(&sb, "\r\n")
	fmt.Fprintf(&sb, "%s", htmlBody)
	return sb.String()
}
