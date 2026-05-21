package filestore

import (
	"testing"
	"time"
)

func TestKeyFromURL(t *testing.T) {
	tests := []struct {
		name   string
		rawURL string
		want   string
	}{
		{
			name:   "simple key",
			rawURL: "https://my-bucket.s3.us-east-1.amazonaws.com/photo.jpg",
			want:   "photo.jpg",
		},
		{
			name:   "nested key",
			rawURL: "https://my-bucket.s3.us-east-1.amazonaws.com/uploads/2024/image.png",
			want:   "uploads/2024/image.png",
		},
		{
			name:   "percent-encoded key",
			rawURL: "https://my-bucket.s3.us-east-1.amazonaws.com/my%20file%20name.pdf",
			want:   "my file name.pdf",
		},
		{
			name:   "root path only",
			rawURL: "https://my-bucket.s3.us-east-1.amazonaws.com/",
			want:   "",
		},
		{
			name:   "no path returns rawURL",
			rawURL: "https://my-bucket.s3.us-east-1.amazonaws.com",
			want:   "https://my-bucket.s3.us-east-1.amazonaws.com",
		},
		{
			name:   "empty string returns empty string",
			rawURL: "",
			want:   "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := KeyFromURL(tt.rawURL)
			if got != tt.want {
				t.Errorf("KeyFromURL(%q) = %q, want %q", tt.rawURL, got, tt.want)
			}
		})
	}
}

func TestObjectURL(t *testing.T) {
	s := &S3FileStore{bucket: "test-bucket", region: "sa-east-1"}

	tests := []struct {
		key  string
		want string
	}{
		{"file.txt", "https://test-bucket.s3.sa-east-1.amazonaws.com/file.txt"},
		{"uploads/photo.jpg", "https://test-bucket.s3.sa-east-1.amazonaws.com/uploads/photo.jpg"},
		{"my file.pdf", "https://test-bucket.s3.sa-east-1.amazonaws.com/my%20file.pdf"},
	}

	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			got := s.objectURL(tt.key)
			if got != tt.want {
				t.Errorf("objectURL(%q) = %q, want %q", tt.key, got, tt.want)
			}
		})
	}
}

// objectURL and KeyFromURL are inverses for simple (no special char) keys.
func TestKeyFromURLRoundTrip(t *testing.T) {
	s := &S3FileStore{bucket: "roundtrip-bucket", region: "us-west-2"}
	keys := []string{
		"document.pdf",
		"uploads/folder/image.png",
	}
	for _, key := range keys {
		got := KeyFromURL(s.objectURL(key))
		if got != key {
			t.Errorf("round-trip(%q): got %q", key, got)
		}
	}
}

func TestGetDownloadURLNotImplemented(t *testing.T) {
	s := &S3FileStore{bucket: "bucket", region: "us-east-1"}
	_, err := s.GetDownloadURL("some-key", time.Hour)
	if err == nil {
		t.Fatal("expected error from GetDownloadURL, got nil")
	}
}
