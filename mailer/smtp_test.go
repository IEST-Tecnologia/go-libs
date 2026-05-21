package mailer

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
)

// --- buildMessage ---

func TestBuildMessage(t *testing.T) {
	msg := buildMessage("Sender <sender@example.com>", "recipient@example.com", "Hello World", "<h1>Hi</h1>")

	checks := []string{
		"From: Sender <sender@example.com>\r\n",
		"To: recipient@example.com\r\n",
		"Subject: Hello World\r\n",
		"MIME-Version: 1.0\r\n",
		"Content-Type: text/html; charset=\"UTF-8\"\r\n",
		"<h1>Hi</h1>",
	}
	for _, check := range checks {
		if !strings.Contains(msg, check) {
			t.Errorf("buildMessage output missing %q", check)
		}
	}
}

func TestBuildMessageEndsWithBody(t *testing.T) {
	body := "<p>test body</p>"
	msg := buildMessage("a@b.com", "c@d.com", "subj", body)
	if !strings.HasSuffix(msg, body) {
		t.Errorf("message does not end with body; got:\n%s", msg)
	}
}

// --- envelopeAddress ---

func TestEnvelopeAddress(t *testing.T) {
	tests := []struct {
		input   string
		want    string
		wantErr bool
	}{
		{"user@example.com", "user@example.com", false},
		{"Display Name <user@example.com>", "user@example.com", false},
		{`"user@example.com"`, "user@example.com", false},
		{`'user@example.com'`, "user@example.com", false},
		{"not-an-email", "", true},
		{"", "", true},
		{"missing-at-sign", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := envelopeAddress(tt.input)
			if (err != nil) != tt.wantErr {
				t.Fatalf("envelopeAddress(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			}
			if !tt.wantErr && got != tt.want {
				t.Errorf("envelopeAddress(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

// --- NewSMTPMailer ---

func TestNewSMTPMailer(t *testing.T) {
	cfg := &SMTPConfig{Host: "smtp.example.com", Port: "587", Username: "u", Password: "p"}
	m := NewSMTPMailer(cfg)
	if m == nil {
		t.Fatal("NewSMTPMailer returned nil")
	}
}

// --- Send (non-TLS path via fake SMTP server) ---

// fakeSMTPServer is a minimal SMTP server for testing.
type fakeSMTPServer struct {
	listener net.Listener
	mu       sync.Mutex
	messages []string
}

func newFakeSMTPServer(t *testing.T) *fakeSMTPServer {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &fakeSMTPServer{listener: l}
	go s.serve()
	t.Cleanup(func() { l.Close() })
	return s
}

func (s *fakeSMTPServer) host() string {
	host, _, _ := net.SplitHostPort(s.listener.Addr().String())
	return host
}

func (s *fakeSMTPServer) port() string {
	_, port, _ := net.SplitHostPort(s.listener.Addr().String())
	return port
}

func (s *fakeSMTPServer) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *fakeSMTPServer) handleConn(conn net.Conn) {
	defer conn.Close()
	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))

	writeLine := func(format string, args ...any) {
		fmt.Fprintf(rw, format+"\r\n", args...)
		rw.Flush() //nolint:errcheck
	}

	writeLine("220 localhost ESMTP test")

	inData := false
	var dataLines []string

	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")

		if inData {
			if line == "." {
				s.mu.Lock()
				s.messages = append(s.messages, strings.Join(dataLines, "\r\n"))
				s.mu.Unlock()
				dataLines = nil
				inData = false
				writeLine("250 OK")
			} else {
				// undo dot-stuffing
				if strings.HasPrefix(line, "..") {
					line = line[1:]
				}
				dataLines = append(dataLines, line)
			}
			continue
		}

		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
			writeLine("250-localhost")
			writeLine("250 AUTH PLAIN LOGIN")
		case strings.HasPrefix(upper, "AUTH"):
			writeLine("235 Authentication successful")
		case strings.HasPrefix(upper, "MAIL FROM"):
			writeLine("250 OK")
		case strings.HasPrefix(upper, "RCPT TO"):
			writeLine("250 OK")
		case upper == "DATA":
			writeLine("354 Start input; end with <CRLF>.<CRLF>")
			inData = true
		case upper == "QUIT":
			writeLine("221 Bye")
			return
		default:
			writeLine("500 Unknown command")
		}
	}
}

func TestSend(t *testing.T) {
	srv := newFakeSMTPServer(t)

	m := NewSMTPMailer(&SMTPConfig{
		Host:     srv.host(),
		Port:     srv.port(),
		Username: "sender@example.com",
		Password: "secret",
	})

	err := m.Send(
		"Sender Name <sender@example.com>",
		"recipient@example.com",
		"Test Subject",
		"<p>Hello, world!</p>",
	)
	if err != nil {
		t.Fatalf("Send error: %v", err)
	}

	srv.mu.Lock()
	msgs := srv.messages
	srv.mu.Unlock()

	if len(msgs) != 1 {
		t.Fatalf("server received %d messages, want 1", len(msgs))
	}

	msg := msgs[0]
	checks := []string{
		"From: Sender Name <sender@example.com>",
		"To: recipient@example.com",
		"Subject: Test Subject",
		"Content-Type: text/html",
		"<p>Hello, world!</p>",
	}
	for _, check := range checks {
		if !strings.Contains(msg, check) {
			t.Errorf("message missing %q\nfull message:\n%s", check, msg)
		}
	}
}

func TestSendInvalidToAddress(t *testing.T) {
	m := NewSMTPMailer(&SMTPConfig{
		Host:     "127.0.0.1",
		Port:     "25",
		Username: "u@example.com",
		Password: "p",
	})

	// envelopeAddress is called before any dial, so no network contact occurs.
	err := m.Send("from@example.com", "not-a-valid-address", "subj", "body")
	if err == nil {
		t.Fatal("expected error for invalid to address, got nil")
	}
}

func TestSendWithDisplayNameTo(t *testing.T) {
	srv := newFakeSMTPServer(t)

	m := NewSMTPMailer(&SMTPConfig{
		Host:     srv.host(),
		Port:     srv.port(),
		Username: "sender@example.com",
		Password: "secret",
	})

	err := m.Send(
		"sender@example.com",
		"Recipient Name <recipient@example.com>",
		"Subject",
		"<b>bold</b>",
	)
	if err != nil {
		t.Fatalf("Send error: %v", err)
	}

	srv.mu.Lock()
	count := len(srv.messages)
	srv.mu.Unlock()

	if count != 1 {
		t.Fatalf("server received %d messages, want 1", count)
	}
}
