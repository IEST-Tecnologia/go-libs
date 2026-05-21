package filestore

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

type S3FileStore struct {
	client *s3.Client
	bucket string
	region string
}

func NewS3FileStore(bucket, region string, ctx context.Context) (*S3FileStore, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, err
	}
	client := s3.NewFromConfig(cfg)

	return &S3FileStore{
		client: client,
		bucket: bucket,
		region: region,
	}, nil
}

func (s *S3FileStore) Upload(file io.Reader, keyName string, contentType string, ctx context.Context) (string, error) {
	_, err := s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      &s.bucket,
		Key:         &keyName,
		Body:        file,
		ContentType: aws.String(contentType),
	})
	if err != nil {
		return "", err
	}
	return s.objectURL(keyName), nil
}

func (s *S3FileStore) GetDownloadURL(key string, expiration time.Duration) (string, error) {
	return "", fmt.Errorf("not implemented")
}

func (s *S3FileStore) Delete(key string, ctx context.Context) error {
	_, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: &s.bucket,
		Key:    &key,
	})
	if err != nil {
		return fmt.Errorf("failed to delete object %s: %w", key, err)
	}
	return nil
}

// objectURL builds a properly percent-encoded HTTPS URL for an S3 object key.
func (s *S3FileStore) objectURL(key string) string {
	u := &url.URL{
		Scheme: "https",
		Host:   fmt.Sprintf("%s.s3.%s.amazonaws.com", s.bucket, s.region),
		Path:   "/" + key,
	}
	return u.String()
}

// KeyFromURL extracts the S3 object key from a full S3 URL.
// URL format: https://{bucket}.s3.{region}.amazonaws.com/{key}
func KeyFromURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || len(u.Path) == 0 {
		return rawURL
	}
	return u.Path[1:] // strip leading "/"
}
