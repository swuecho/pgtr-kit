package store

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

// S3 implements Store against any S3-compatible service (AWS S3, Cloudflare R2,
// MinIO, Tigris, s3-file) using pure-Go AWS Signature Version 4 with zero external deps.
type S3 struct {
	Bucket    string
	Prefix    string
	Region    string
	Endpoint  string
	AccessKey string
	SecretKey string
	Session   string
	PathStyle bool
	Client    *http.Client
}

// OpenS3 parses s3://bucket[/prefix] and loads credentials from environment:
//   - AWS_ACCESS_KEY_ID
//   - AWS_SECRET_ACCESS_KEY
//   - AWS_SESSION_TOKEN (optional)
//   - AWS_REGION (default: us-east-1)
//   - AWS_ENDPOINT_URL (optional, for R2 / MinIO / s3-file / custom S3)
func OpenS3(uri string) (*S3, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "s3" || u.Host == "" {
		return nil, fmt.Errorf("invalid S3 URI %q (expected s3://bucket/prefix)", uri)
	}
	region := os.Getenv("AWS_REGION")
	if region == "" {
		region = os.Getenv("AWS_DEFAULT_REGION")
	}
	if region == "" {
		region = "us-east-1"
	}
	ak := os.Getenv("AWS_ACCESS_KEY_ID")
	sk := os.Getenv("AWS_SECRET_ACCESS_KEY")
	if ak == "" || sk == "" {
		return nil, fmt.Errorf("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must be set for %s", uri)
	}
	endpoint := strings.TrimRight(os.Getenv("AWS_ENDPOINT_URL"), "/")
	pathStyle := endpoint != ""
	if endpoint == "" {
		endpoint = fmt.Sprintf("https://%s.s3.%s.amazonaws.com", u.Host, region)
	}
	prefix := strings.Trim(u.Path, "/")
	return &S3{
		Bucket:    u.Host,
		Prefix:    prefix,
		Region:    region,
		Endpoint:  endpoint,
		AccessKey: ak,
		SecretKey: sk,
		Session:   os.Getenv("AWS_SESSION_TOKEN"),
		PathStyle: pathStyle,
		Client:    &http.Client{Timeout: 5 * time.Minute},
	}, nil
}

func (s *S3) String() string {
	if s.Prefix != "" {
		return fmt.Sprintf("s3://%s/%s", s.Bucket, s.Prefix)
	}
	return fmt.Sprintf("s3://%s", s.Bucket)
}

func (s *S3) fullKey(key string) string {
	key = strings.TrimLeft(key, "/")
	if s.Prefix == "" {
		return key
	}
	return s.Prefix + "/" + key
}

func (s *S3) objectURL(key string, query url.Values) string {
	fk := s.fullKey(key)
	var base string
	if s.PathStyle {
		base = fmt.Sprintf("%s/%s", s.Endpoint, s.Bucket)
	} else {
		base = s.Endpoint
	}
	if fk != "" {
		parts := strings.Split(fk, "/")
		for i, p := range parts {
			parts[i] = awsEscape(p)
		}
		base += "/" + strings.Join(parts, "/")
	} else {
		base += "/"
	}
	if len(query) > 0 {
		base += "?" + canonicalQuery(query)
	}
	return base
}

func (s *S3) bucketURL(query url.Values) string {
	var base string
	if s.PathStyle {
		base = fmt.Sprintf("%s/%s", s.Endpoint, s.Bucket)
	} else {
		base = s.Endpoint + "/"
	}
	if len(query) > 0 {
		base += "?" + canonicalQuery(query)
	}
	return base
}

func isRetryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || code == http.StatusInternalServerError ||
		code == http.StatusBadGateway || code == http.StatusServiceUnavailable ||
		code == http.StatusGatewayTimeout
}

func (s *S3) doURL(ctx context.Context, method, u string, body []byte) (*http.Response, error) {
	backoffs := []time.Duration{50 * time.Millisecond, 150 * time.Millisecond, 350 * time.Millisecond}
	var lastErr error
	for attempt := 0; attempt <= len(backoffs); attempt++ {
		var r io.Reader
		if body != nil {
			r = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, u, r)
		if err != nil {
			return nil, err
		}
		if body != nil {
			req.ContentLength = int64(len(body))
		}
		s.signV4(req, body)
		resp, err := s.Client.Do(req)
		if err == nil {
			if !isRetryableStatus(resp.StatusCode) || attempt == len(backoffs) {
				return resp, nil
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
		} else {
			lastErr = err
			if ctx.Err() != nil || attempt == len(backoffs) {
				return nil, lastErr
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoffs[attempt]):
		}
	}
	return nil, lastErr
}

func (s *S3) do(ctx context.Context, method, key string, query url.Values, body []byte) (*http.Response, error) {
	return s.doURL(ctx, method, s.objectURL(key, query), body)
}

func (s *S3) Get(ctx context.Context, key string) ([]byte, error) {
	resp, err := s.do(ctx, http.MethodGet, key, nil, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("s3 GET %s: %s: %s", key, resp.Status, strings.TrimSpace(string(b)))
	}
	return io.ReadAll(resp.Body)
}

func (s *S3) Put(ctx context.Context, key string, data []byte) error {
	resp, err := s.do(ctx, http.MethodPut, key, nil, data)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("s3 PUT %s: %s: %s", key, resp.Status, strings.TrimSpace(string(b)))
	}
	return nil
}

func (s *S3) Delete(ctx context.Context, key string) error {
	resp, err := s.do(ctx, http.MethodDelete, key, nil, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	return fmt.Errorf("s3 DELETE %s: %s: %s", key, resp.Status, strings.TrimSpace(string(b)))
}

type listBucketResult struct {
	Contents              []struct{ Key string } `xml:"Contents"`
	IsTruncated           bool                   `xml:"IsTruncated"`
	NextContinuationToken string                 `xml:"NextContinuationToken"`
}

func (s *S3) List(ctx context.Context, prefix string) ([]string, error) {
	fullPrefix := s.fullKey(prefix)
	var keys []string
	token := ""
	for {
		q := url.Values{}
		q.Set("list-type", "2")
		if fullPrefix != "" {
			q.Set("prefix", fullPrefix)
		}
		if token != "" {
			q.Set("continuation-token", token)
		}
		resp, err := s.doURL(ctx, http.MethodGet, s.bucketURL(q), nil)
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("s3 LIST: %s: %s", resp.Status, strings.TrimSpace(string(body)))
		}
		var res listBucketResult
		if err := xml.Unmarshal(body, &res); err != nil {
			return nil, fmt.Errorf("s3 LIST xml: %w", err)
		}
		strip := ""
		if s.Prefix != "" {
			strip = s.Prefix + "/"
		}
		for _, item := range res.Contents {
			keys = append(keys, strings.TrimPrefix(item.Key, strip))
		}
		if !res.IsTruncated || res.NextContinuationToken == "" {
			break
		}
		token = res.NextContinuationToken
	}
	return keys, nil
}

// --- AWS SigV4 signing -------------------------------------------------------

func (s *S3) signV4(req *http.Request, payload []byte) {
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadHash := sha256Hex(payload)

	req.Header.Set("Host", req.URL.Host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if s.Session != "" {
		req.Header.Set("X-Amz-Security-Token", s.Session)
	}

	signed := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	if s.Session != "" {
		signed = append(signed, "x-amz-security-token")
	}
	sort.Strings(signed)

	var canonHeaders strings.Builder
	for _, h := range signed {
		val := req.Header.Get(h)
		if h == "host" {
			val = req.URL.Host
		}
		canonHeaders.WriteString(h)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(strings.TrimSpace(val))
		canonHeaders.WriteByte('\n')
	}

	canonURI := req.URL.EscapedPath()
	if canonURI == "" {
		canonURI = "/"
	}
	canonReq := strings.Join([]string{
		req.Method,
		canonURI,
		canonicalQuery(req.URL.Query()),
		canonHeaders.String(),
		strings.Join(signed, ";"),
		payloadHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, s.Region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256Hex([]byte(canonReq)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+s.SecretKey), dateStamp)
	kRegion := hmacSHA256(kDate, s.Region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	auth := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s.AccessKey, scope, strings.Join(signed, ";"), sig)
	req.Header.Set("Authorization", auth)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, msg string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(msg))
	return mac.Sum(nil)
}

func awsEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func canonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, awsEscape(k)+"="+awsEscape(v))
		}
	}
	return strings.Join(parts, "&")
}
