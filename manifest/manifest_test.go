package manifest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/swuecho/pgtr-kit/pgtr"
)

func TestEncodeExpandRunsEdgeCases(t *testing.T) {
	if runs := EncodeRuns(nil); runs != nil {
		t.Fatalf("expected nil for empty input, got %v", runs)
	}
	single := EncodeRuns([]uint32{42})
	if len(single) != 1 || single[0].Start != 42 || single[0].Count != 1 {
		t.Fatalf("unexpected single run: %+v", single)
	}
	in := []uint32{2, 3, 4, 7, 10, 11, 100}
	runs := EncodeRuns(in)
	if len(runs) != 4 {
		t.Fatalf("expected 4 runs, got %d: %+v", len(runs), runs)
	}
	got := ExpandRuns(runs)
	if len(got) != len(in) {
		t.Fatalf("expanded len %d != %d", len(got), len(in))
	}
	for _, b := range in {
		if _, ok := got[b]; !ok {
			t.Fatalf("missing block %d", b)
		}
	}
}

func TestBuildBlockIndexNewestWins(t *testing.T) {
	m := &Manifest{
		Packs: []PackRef{
			{Key: "p0", Runs: []BlockRun{{Start: 2, Count: 5}}},  // 2,3,4,5,6
			{Key: "p1", Runs: []BlockRun{{Start: 4, Count: 2}}},  // overrides 4,5
			{Key: "p2", Runs: []BlockRun{{Start: 5, Count: 10}}}, // overrides 5..14
		},
	}
	idx := m.BuildBlockIndex()
	if idx[2] != 0 || idx[3] != 0 {
		t.Fatalf("expected blocks 2,3 -> pack 0, got %d,%d", idx[2], idx[3])
	}
	if idx[4] != 1 {
		t.Fatalf("expected block 4 -> pack 1, got %d", idx[4])
	}
	if idx[5] != 2 || idx[14] != 2 {
		t.Fatalf("expected blocks 5,14 -> pack 2, got %d,%d", idx[5], idx[14])
	}
}

func TestEncodeDecodePackAndIntegrity(t *testing.T) {
	p := filepath.Join(t.TempDir(), "test.pgtr")
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	var b2, b5 [pgtr.BlckSz]byte
	for i := range b2 {
		b2[i] = byte(i % 251)
		b5[i] = byte((i * 7) % 251)
	}
	_, _ = f.WriteAt(b2[:], 2*pgtr.BlckSz)
	_, _ = f.WriteAt(b5[:], 5*pgtr.BlckSz)
	f.Close()

	c, err := pgtr.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	packData, sha, err := EncodePack(c, []uint32{2, 5})
	if err != nil {
		t.Fatalf("EncodePack: %v", err)
	}

	got := make(map[uint32][]byte)
	n, err := DecodePack(packData, sha, func(blk uint32, page []byte) error {
		cp := make([]byte, len(page))
		copy(cp, page)
		got[blk] = cp
		return nil
	})
	if err != nil || n != 2 {
		t.Fatalf("DecodePack: n=%d err=%v", n, err)
	}
	if string(got[2]) != string(b2[:]) || string(got[5]) != string(b5[:]) {
		t.Fatal("decoded block payload mismatch")
	}

	// Corrupt SHA should fail verification.
	if _, err := DecodePack(packData, "0000", func(uint32, []byte) error { return nil }); err == nil {
		t.Fatal("expected sha256 mismatch error")
	}
}
