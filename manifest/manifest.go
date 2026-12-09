// Package manifest defines the remote manifest and compressed block-pack wire
// format shared by pgtr-sync and pgtr-remote.
package manifest

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"time"

	"github.com/swuecho/pgtr-kit/pgtr"
)

const (
	Version          = 1
	LatestKey        = "latest.json"
	PackPrefix       = "packs/"
	ManifestPrefix   = "manifests/"
	MaxBlocksPerPack = 512 // 512 * 8 KB = 4 MB uncompressed per pack
)

// BlockRun is a compact run-length encoding of contiguous block numbers: [Start, Start+Count).
type BlockRun struct {
	Start uint32 `json:"s"`
	Count uint32 `json:"n"`
}

// PackRef describes one immutable gzipped block-pack object on the remote.
type PackRef struct {
	Key     string     `json:"key"`
	SHA256  string     `json:"sha256"`
	NBlocks int        `json:"nblocks"`
	Bytes   int        `json:"bytes"`
	Runs    []BlockRun `json:"runs"`
}

// Manifest is the atomic snapshot pointer stored at latest.json and manifests/seq-<seq>.json.
type Manifest struct {
	Version   int            `json:"version"`
	UpdatedAt time.Time      `json:"updated_at"`
	Seq       uint64         `json:"seq"`
	HeadRoot  uint32         `json:"head_root"`
	TopRoot   uint32         `json:"top_root"`
	FileHWM   uint32         `json:"file_hwm"`
	NRoots    uint32         `json:"nroots"`
	LastGen   uint64         `json:"last_gen"`
	HeadB64   string         `json:"head_b64"` // raw 8 KB PfHead block
	Roots     []pgtr.RootEnt `json:"roots"`
	Packs     []PackRef      `json:"packs"` // ordered oldest -> newest (later packs override reused block numbers)
}

// BuildBlockIndex maps every block number present in m.Packs to the index in
// m.Packs of the newest pack containing that block.
func (m *Manifest) BuildBlockIndex() map[uint32]int {
	idx := make(map[uint32]int)
	for pi, p := range m.Packs {
		for _, r := range p.Runs {
			for b := r.Start; b < r.Start+r.Count; b++ {
				idx[b] = pi
			}
		}
	}
	return idx
}

// EncodeRuns compresses sorted block numbers into contiguous runs.
func EncodeRuns(blks []uint32) []BlockRun {
	if len(blks) == 0 {
		return nil
	}
	var runs []BlockRun
	start := blks[0]
	count := uint32(1)
	for i := 1; i < len(blks); i++ {
		if blks[i] == start+count {
			count++
		} else {
			runs = append(runs, BlockRun{Start: start, Count: count})
			start = blks[i]
			count = 1
		}
	}
	runs = append(runs, BlockRun{Start: start, Count: count})
	return runs
}

// ExpandRuns expands RLE runs into a map of block numbers.
func ExpandRuns(runs []BlockRun) map[uint32]struct{} {
	m := make(map[uint32]struct{})
	for _, r := range runs {
		for b := r.Start; b < r.Start+r.Count; b++ {
			m[b] = struct{}{}
		}
	}
	return m
}

// DecodeHead decodes the raw 8 KB PfHead block from the manifest.
func (m *Manifest) DecodeHead() ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(m.HeadB64)
	if err != nil {
		return nil, fmt.Errorf("decode head_b64: %w", err)
	}
	if len(raw) != pgtr.BlckSz {
		return nil, fmt.Errorf("bad head length %d", len(raw))
	}
	if err := pgtr.VerifyMeta(raw, pgtr.KindHead); err != nil {
		return nil, fmt.Errorf("corrupt manifest head: %w", err)
	}
	return raw, nil
}

// EncodePack builds a gzipped block pack from container blocks.
// Wire format (inside gzip):
//
//	[4-byte magic "PGSK"][uint32 count] followed by `count` entries of:
//	[uint32 blkno][8192 bytes data]
func EncodePack(c *pgtr.Container, blks []uint32) (data []byte, shaHex string, err error) {
	var raw bytes.Buffer
	gz, err := gzip.NewWriterLevel(&raw, gzip.BestSpeed)
	if err != nil {
		return nil, "", err
	}
	var hdr [8]byte
	copy(hdr[0:4], "PGSK")
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(blks)))
	if _, err := gz.Write(hdr[:]); err != nil {
		return nil, "", err
	}
	var rec [4 + pgtr.BlckSz]byte
	for _, b := range blks {
		binary.LittleEndian.PutUint32(rec[0:4], b)
		if err := c.ReadBlock(b, rec[4:]); err != nil {
			return nil, "", err
		}
		if _, err := gz.Write(rec[:]); err != nil {
			return nil, "", err
		}
	}
	if err := gz.Close(); err != nil {
		return nil, "", err
	}
	out := raw.Bytes()
	sum := sha256.Sum256(out)
	return out, hex.EncodeToString(sum[:]), nil
}

// DecodePack verifies SHA-256, decompresses a block pack, and invokes fn for each block.
func DecodePack(data []byte, wantSHA string, fn func(blk uint32, page []byte) error) (int, error) {
	if wantSHA != "" {
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if got != wantSHA {
			return 0, fmt.Errorf("pack sha256 mismatch: got %s, want %s", got, wantSHA)
		}
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return 0, err
	}
	defer gz.Close()

	var hdr [8]byte
	if _, err := io.ReadFull(gz, hdr[:]); err != nil {
		return 0, fmt.Errorf("pack header: %w", err)
	}
	if string(hdr[0:4]) != "PGSK" {
		return 0, fmt.Errorf("bad pack magic %q", string(hdr[0:4]))
	}
	count := int(binary.LittleEndian.Uint32(hdr[4:8]))
	var rec [4 + pgtr.BlckSz]byte
	for i := 0; i < count; i++ {
		if _, err := io.ReadFull(gz, rec[:]); err != nil {
			return i, fmt.Errorf("pack record %d/%d: %w", i, count, err)
		}
		blk := binary.LittleEndian.Uint32(rec[0:4])
		if err := fn(blk, rec[4:]); err != nil {
			return i, err
		}
	}
	return count, nil
}
