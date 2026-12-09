// Package store defines the object storage interface for pgtr remotes
// (local filesystem and S3-compatible object stores including s3-file).
package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// ErrNotFound is returned when a key does not exist on the remote.
var ErrNotFound = errors.New("object not found")

// Store is a minimal key-value object store interface.
type Store interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Put(ctx context.Context, key string, data []byte) error
	Delete(ctx context.Context, key string) error
	List(ctx context.Context, prefix string) ([]string, error)
	String() string
}

// Open opens a remote store from a URI:
//   - s3://bucket[/prefix]       (uses AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_REGION, AWS_ENDPOINT_URL)
//   - file:///path/to/dir        (local filesystem)
//   - /path/to/dir or ./dir      (local filesystem)
func Open(uri string) (Store, error) {
	if strings.HasPrefix(uri, "s3://") {
		return OpenS3(uri)
	}
	if strings.HasPrefix(uri, "file://") {
		return OpenLocal(strings.TrimPrefix(uri, "file://"))
	}
	if strings.Contains(uri, "://") {
		return nil, fmt.Errorf("unsupported remote scheme in %q (use s3:// or file://)", uri)
	}
	return OpenLocal(uri)
}
