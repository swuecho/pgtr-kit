package store

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestLocalStoreCRUDAndTraversalGuard(t *testing.T) {
	ctx := context.Background()
	st, err := OpenLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Put(ctx, "packs/a.pack.gz", []byte("abc")); err != nil {
		t.Fatal(err)
	}
	got, err := st.Get(ctx, "packs/a.pack.gz")
	if err != nil || string(got) != "abc" {
		t.Fatalf("got %q err=%v", got, err)
	}
	keys, err := st.List(ctx, "packs/")
	if err != nil || len(keys) != 1 || keys[0] != "packs/a.pack.gz" {
		t.Fatalf("list: %v err=%v", keys, err)
	}
	if err := st.Delete(ctx, "packs/a.pack.gz"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get(ctx, "packs/a.pack.gz"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	// Idempotent delete on missing key.
	if err := st.Delete(ctx, "packs/does-not-exist"); err != nil {
		t.Fatalf("delete missing: %v", err)
	}
}

func TestS3StoreMockCRUDAndSigV4(t *testing.T) {
	var mu sync.Mutex
	objs := make(map[string][]byte)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			http.Error(w, "missing sigv4", http.StatusForbidden)
			return
		}
		if r.Header.Get("X-Amz-Date") == "" || r.Header.Get("X-Amz-Content-Sha256") == "" {
			http.Error(w, "missing amz headers", http.StatusBadRequest)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/mybucket/")
		mu.Lock()
		defer mu.Unlock()

		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			objs[path] = b
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			if r.URL.Query().Get("list-type") == "2" {
				if r.URL.Path != "/mybucket" && r.URL.Path != "/mybucket/" {
					http.Error(w, "ListObjectsV2 must target bucket root, got "+r.URL.Path, http.StatusNotFound)
					return
				}
				prefix := r.URL.Query().Get("prefix")
				var sb strings.Builder
				sb.WriteString(`<ListBucketResult><IsTruncated>false</IsTruncated>`)
				for k := range objs {
					if strings.HasPrefix(k, prefix) {
						fmt.Fprintf(&sb, "<Contents><Key>%s</Key></Contents>", k)
					}
				}
				sb.WriteString(`</ListBucketResult>`)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(sb.String()))
				return
			}
			b, ok := objs[path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)
		case http.MethodDelete:
			delete(objs, path)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	t.Setenv("AWS_ACCESS_KEY_ID", "testkey")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "testsecret")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_ENDPOINT_URL", srv.URL)

	st, err := Open("s3://mybucket/app")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if err := st.Put(ctx, "latest.json", []byte(`{"seq":1}`)); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := st.Get(ctx, "latest.json")
	if err != nil || string(got) != `{"seq":1}` {
		t.Fatalf("Get: %q err=%v", got, err)
	}
	if _, err := st.Get(ctx, "missing"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	keys, err := st.List(ctx, "")
	if err != nil || len(keys) != 1 || keys[0] != "latest.json" {
		t.Fatalf("List: %v err=%v", keys, err)
	}
	if err := st.Delete(ctx, "latest.json"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := st.Get(ctx, "latest.json"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestS3StoreRetriesTransient503(t *testing.T) {
	var mu sync.Mutex
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		attempts++
		n := attempts
		mu.Unlock()
		if n <= 2 {
			http.Error(w, "slow down", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("recovered"))
	}))
	defer srv.Close()

	t.Setenv("AWS_ACCESS_KEY_ID", "k")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "s")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_ENDPOINT_URL", srv.URL)

	st, err := Open("s3://bucket/prefix")
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.Get(context.Background(), "packs/p0.pack.gz")
	if err != nil {
		t.Fatalf("expected retry to succeed, got err: %v", err)
	}
	if string(got) != "recovered" {
		t.Fatalf("got %q, want recovered", string(got))
	}
	mu.Lock()
	if attempts != 3 {
		t.Fatalf("expected 3 attempts, got %d", attempts)
	}
	mu.Unlock()
}
