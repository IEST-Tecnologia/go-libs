package filestore

import (
	"context"
	"io"
	"time"
)

type Filestore interface {
	Upload(file io.Reader, key string, contentType string, ctx context.Context) (string, error)
	GetDownloadURL(key string, expiration time.Duration) (string, error)
	Delete(key string, ctx context.Context) error
}
