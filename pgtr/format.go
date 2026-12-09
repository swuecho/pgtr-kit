// Package pgtr implements format v4 parsing, encoding, and block-graph walking
// for pgtr-file single-file PostgreSQL storage containers.
package pgtr

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"strings"
	"syscall"
)

const (
	BlckSz       = 8192
	Magic        = 0x52544750 // "PGTR" little-endian
	Version      = 4
	KindHead     = 1
	KindRoot     = 2
	KindMap      = 3
	KindDir      = 4
	KindStream   = 5
	MapEntries   = (BlckSz - 16) / 4     // 2044
	DirEntries   = (BlckSz - 16 - 8) / 4 // 2042
	StreamData   = BlckSz - 16 - 8       // 8168
	RootEntSize  = 96
	ForkRecSize  = 24
	FileRecSize  = 24
	ChunkSize    = 8
	RootShutdown = 0x1
	RootMark     = 0x2
)

var crc32cTable = crc32.MakeTable(crc32.Castagnoli)

// CRC32C computes Castagnoli CRC-32C (hardware-accelerated on arm64/amd64).
func CRC32C(b []byte) uint32 {
	return crc32.Checksum(b, crc32cTable)
}

// SealMeta writes kind, gen, and CRC-32C into an 8 KB metadata block header.
func SealMeta(blk []byte, kind uint32, gen uint64) {
	binary.LittleEndian.PutUint32(blk[4:8], kind)
	binary.LittleEndian.PutUint64(blk[8:16], gen)
	crc := CRC32C(blk[4:])
	binary.LittleEndian.PutUint32(blk[0:4], crc)
}

// VerifyMeta checks the block header kind and CRC-32C over bytes [4..8192).
func VerifyMeta(blk []byte, wantKind uint32) error {
	if len(blk) != BlckSz {
		return fmt.Errorf("bad block length %d", len(blk))
	}
	gotCRC := binary.LittleEndian.Uint32(blk[0:4])
	kind := binary.LittleEndian.Uint32(blk[4:8])
	if kind != wantKind {
		return fmt.Errorf("unexpected block kind %d (want %d)", kind, wantKind)
	}
	wantCRC := CRC32C(blk[4:])
	if gotCRC != wantCRC {
		return fmt.Errorf("CRC mismatch: got 0x%08x, want 0x%08x", gotCRC, wantCRC)
	}
	return nil
}

// Head is the decoded PfHead from block 0 or 1.
type Head struct {
	Raw      [BlckSz]byte
	Slot     int
	Gen      uint64
	Seq      uint64
	HeadRoot uint32
	TopRoot  uint32
	FileHWM  uint32
	RootList uint32
	NRoots   uint32
	MaxTLI   uint32
	LastGen  uint64
}

// DecodeHead parses and verifies a raw 8 KB PfHead block.
func DecodeHead(blk []byte) (*Head, error) {
	if err := VerifyMeta(blk, KindHead); err != nil {
		return nil, err
	}
	magic := binary.LittleEndian.Uint32(blk[16:20])
	ver := binary.LittleEndian.Uint32(blk[20:24])
	blcksz := binary.LittleEndian.Uint32(blk[24:28])
	if magic != Magic {
		return nil, fmt.Errorf("bad magic 0x%08x", magic)
	}
	if ver != Version || blcksz != BlckSz {
		return nil, fmt.Errorf("unsupported pgtr format version %d (blcksz %d); need v%d/%d",
			ver, blcksz, Version, BlckSz)
	}
	h := &Head{
		Gen:      binary.LittleEndian.Uint64(blk[8:16]),
		Seq:      binary.LittleEndian.Uint64(blk[32:40]),
		HeadRoot: binary.LittleEndian.Uint32(blk[40:44]),
		TopRoot:  binary.LittleEndian.Uint32(blk[44:48]),
		FileHWM:  binary.LittleEndian.Uint32(blk[48:52]),
		RootList: binary.LittleEndian.Uint32(blk[52:56]),
		NRoots:   binary.LittleEndian.Uint32(blk[56:60]),
		MaxTLI:   binary.LittleEndian.Uint32(blk[60:64]),
		LastGen:  binary.LittleEndian.Uint64(blk[64:72]),
	}
	copy(h.Raw[:], blk)
	return h, nil
}

// EncodeHead serializes and seals a Head into an 8 KB PfHead block.
func EncodeHead(h *Head) [BlckSz]byte {
	var buf [BlckSz]byte
	binary.LittleEndian.PutUint32(buf[16:20], Magic)
	binary.LittleEndian.PutUint32(buf[20:24], Version)
	binary.LittleEndian.PutUint32(buf[24:28], BlckSz)
	binary.LittleEndian.PutUint64(buf[32:40], h.Seq)
	binary.LittleEndian.PutUint32(buf[40:44], h.HeadRoot)
	binary.LittleEndian.PutUint32(buf[44:48], h.TopRoot)
	binary.LittleEndian.PutUint32(buf[48:52], h.FileHWM)
	binary.LittleEndian.PutUint32(buf[52:56], h.RootList)
	binary.LittleEndian.PutUint32(buf[56:60], h.NRoots)
	binary.LittleEndian.PutUint32(buf[60:64], h.MaxTLI)
	binary.LittleEndian.PutUint64(buf[64:72], h.LastGen)
	SealMeta(buf[:], KindHead, h.Gen)
	return buf
}

// RootEnt is a decoded PfRootEnt from the root_list stream.
type RootEnt struct {
	Blk    uint32 `json:"blk"`
	Prev   uint32 `json:"prev"`
	Gen    uint64 `json:"gen"`
	TimeUS uint64 `json:"time_us"`
	Flags  uint32 `json:"flags"`
	Name   string `json:"name,omitempty"`
}

// EncodeRootEnt encodes a single 96-byte PfRootEnt record.
func EncodeRootEnt(e RootEnt) [RootEntSize]byte {
	var b [RootEntSize]byte
	binary.LittleEndian.PutUint32(b[0:4], e.Blk)
	binary.LittleEndian.PutUint32(b[4:8], e.Prev)
	binary.LittleEndian.PutUint64(b[8:16], e.Gen)
	binary.LittleEndian.PutUint64(b[16:24], e.TimeUS)
	binary.LittleEndian.PutUint32(b[24:28], e.Flags)
	name := e.Name
	if len(name) > 63 {
		name = name[:63]
	}
	copy(b[32:96], name)
	return b
}

// EncodeStreamBlock builds and seals one 8 KB PfStream block.
func EncodeStreamBlock(payload []byte, next uint32, gen uint64) [BlckSz]byte {
	var buf [BlckSz]byte
	if len(payload) > StreamData {
		panic("payload exceeds StreamData")
	}
	binary.LittleEndian.PutUint32(buf[16:20], next)
	binary.LittleEndian.PutUint32(buf[20:24], uint32(len(payload)))
	copy(buf[24:24+len(payload)], payload)
	SealMeta(buf[:], KindStream, gen)
	return buf
}

// Root is a decoded PfRoot block.
type Root struct {
	Gen        uint64
	PrevRoot   uint32
	OlderRoot  uint32
	TimeUS     uint64
	RedoLSN    uint64
	CkptLSN    uint64
	EndLSN     uint64
	TLI        uint32
	WalSegSize uint32
	FileHWM    uint32
	ForkStream uint32
	FileStream uint32
	NForks     uint32
	NFiles     uint32
	Flags      uint32
	LiveBlocks uint64
	Name       string
}

// ForkRec is a decoded PfForkRec from a root's fork_stream.
type ForkRec struct {
	Spc     uint32
	DB      uint32
	Rel     uint32
	Fork    uint8
	Tomb    uint8
	NBlocks uint32
	DirBlk  uint32
}

// ParseFileStreamChunks parses a root's file_stream payload and returns all
// 8 KB chunk block pointers referenced by the small files and WAL records.
func ParseFileStreamChunks(fileData []byte) ([]uint32, error) {
	var chunks []uint32
	pos := 0
	for pos < len(fileData) {
		if pos+FileRecSize > len(fileData) {
			return nil, errors.New("truncated file record")
		}
		pathlen := int(binary.LittleEndian.Uint16(fileData[pos : pos+2]))
		nchunks := int(binary.LittleEndian.Uint32(fileData[pos+16 : pos+20]))
		pos += FileRecSize
		if pos+pathlen+nchunks*ChunkSize > len(fileData) {
			return nil, errors.New("truncated file record payload")
		}
		pos += pathlen
		for ci := 0; ci < nchunks; ci++ {
			ptr := binary.LittleEndian.Uint32(fileData[pos : pos+4])
			pos += ChunkSize
			chunks = append(chunks, ptr)
		}
	}
	return chunks, nil
}

// Container is an open read-only handle to a .pgtr file holding a shared flock.
type Container struct {
	Path string
	f    *os.File
}

// Open opens a .pgtr file read-only with a non-blocking shared flock so it can
// safely read committed roots even while PostgreSQL is running.
func Open(path string) (*Container, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("lock %s: %w (is an exclusive pgtr-file command running?)", path, err)
	}
	return &Container{Path: path, f: f}, nil
}

// Close releases the shared flock and closes the file.
func (c *Container) Close() error {
	if c.f == nil {
		return nil
	}
	_ = syscall.Flock(int(c.f.Fd()), syscall.LOCK_UN)
	err := c.f.Close()
	c.f = nil
	return err
}

// ReadBlock reads 8 KB block `blk` into dst (len == BlckSz).
func (c *Container) ReadBlock(blk uint32, dst []byte) error {
	if len(dst) != BlckSz {
		return fmt.Errorf("dst must be %d bytes", BlckSz)
	}
	off := int64(blk) * BlckSz
	n, err := c.f.ReadAt(dst, off)
	if err != nil {
		return fmt.Errorf("read block %d: %w", blk, err)
	}
	if n != BlckSz {
		return fmt.Errorf("short read block %d: %d bytes", blk, n)
	}
	return nil
}

// BestHead reads slots 0 and 1 and returns the valid header with the highest seq.
func (c *Container) BestHead() (*Head, error) {
	var best *Head
	var buf [BlckSz]byte
	for slot := 0; slot < 2; slot++ {
		if err := c.ReadBlock(uint32(slot), buf[:]); err != nil {
			continue
		}
		h, err := DecodeHead(buf[:])
		if err != nil {
			continue
		}
		h.Slot = slot
		if best == nil || h.Seq > best.Seq {
			best = h
		}
	}
	if best == nil {
		return nil, errors.New("no valid pgtr v4 header found in slots 0 or 1")
	}
	return best, nil
}

func decodeCString(b []byte) string {
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

// DecodeRoot parses a verified PF_KIND_ROOT block.
func DecodeRoot(blk []byte) (*Root, error) {
	if err := VerifyMeta(blk, KindRoot); err != nil {
		return nil, err
	}
	return &Root{
		Gen:        binary.LittleEndian.Uint64(blk[8:16]),
		PrevRoot:   binary.LittleEndian.Uint32(blk[16:20]),
		OlderRoot:  binary.LittleEndian.Uint32(blk[20:24]),
		TimeUS:     binary.LittleEndian.Uint64(blk[24:32]),
		RedoLSN:    binary.LittleEndian.Uint64(blk[32:40]),
		CkptLSN:    binary.LittleEndian.Uint64(blk[40:48]),
		EndLSN:     binary.LittleEndian.Uint64(blk[48:56]),
		TLI:        binary.LittleEndian.Uint32(blk[56:60]),
		WalSegSize: binary.LittleEndian.Uint32(blk[60:64]),
		FileHWM:    binary.LittleEndian.Uint32(blk[64:68]),
		ForkStream: binary.LittleEndian.Uint32(blk[68:72]),
		FileStream: binary.LittleEndian.Uint32(blk[72:76]),
		NForks:     binary.LittleEndian.Uint32(blk[76:80]),
		NFiles:     binary.LittleEndian.Uint32(blk[80:84]),
		Flags:      binary.LittleEndian.Uint32(blk[84:88]),
		LiveBlocks: binary.LittleEndian.Uint64(blk[88:96]),
		Name:       decodeCString(blk[96:160]),
	}, nil
}

// ReadStream reads a PF_KIND_STREAM chain starting at headBlk, returning the
// concatenated payload and the list of stream block numbers visited.
func (c *Container) ReadStream(headBlk uint32, hwm uint32) ([]byte, []uint32, error) {
	if headBlk == 0 {
		return nil, nil, nil
	}
	var out []byte
	var blks []uint32
	var buf [BlckSz]byte
	cur := headBlk
	for cur != 0 {
		if cur < 2 || cur >= hwm {
			return nil, nil, fmt.Errorf("stream block %d out of range [2, %d)", cur, hwm)
		}
		if uint32(len(blks)) >= hwm {
			return nil, nil, errors.New("cycle detected in stream")
		}
		if err := c.ReadBlock(cur, buf[:]); err != nil {
			return nil, nil, err
		}
		if err := VerifyMeta(buf[:], KindStream); err != nil {
			return nil, nil, fmt.Errorf("stream block %d: %w", cur, err)
		}
		next := binary.LittleEndian.Uint32(buf[16:20])
		used := binary.LittleEndian.Uint32(buf[20:24])
		if used > StreamData {
			return nil, nil, fmt.Errorf("stream block %d: invalid used=%d", cur, used)
		}
		blks = append(blks, cur)
		out = append(out, buf[24:24+used]...)
		cur = next
	}
	return out, blks, nil
}

// ReadRootList decodes the root_list stream referenced by head.
func (c *Container) ReadRootList(h *Head) ([]RootEnt, []uint32, error) {
	data, blks, err := c.ReadStream(h.RootList, h.FileHWM)
	if err != nil {
		return nil, nil, err
	}
	want := int(h.NRoots) * RootEntSize
	if len(data) != want {
		return nil, nil, fmt.Errorf("root_list size %d != %d (%d roots)", len(data), want, h.NRoots)
	}
	ents := make([]RootEnt, h.NRoots)
	for i := range ents {
		off := i * RootEntSize
		ents[i] = RootEnt{
			Blk:    binary.LittleEndian.Uint32(data[off : off+4]),
			Prev:   binary.LittleEndian.Uint32(data[off+4 : off+8]),
			Gen:    binary.LittleEndian.Uint64(data[off+8 : off+16]),
			TimeUS: binary.LittleEndian.Uint64(data[off+16 : off+24]),
			Flags:  binary.LittleEndian.Uint32(data[off+24 : off+28]),
			Name:   decodeCString(data[off+32 : off+96]),
		}
	}
	return ents, blks, nil
}

// ReadHeadOnly opens path briefly, reads the best header (without holding a
// long-lived lock), and returns it. Used by watch polling.
func ReadHeadOnly(path string) (*Head, error) {
	c, err := Open(path)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return c.BestHead()
}

var _ io.ReaderAt = (*os.File)(nil)
