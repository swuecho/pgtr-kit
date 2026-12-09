package pgtr

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestSealVerifyMeta(t *testing.T) {
	var blk [BlckSz]byte
	copy(blk[16:], "hello pgtr v4")
	SealMeta(blk[:], KindRoot, 42)

	if err := VerifyMeta(blk[:], KindRoot); err != nil {
		t.Fatalf("VerifyMeta valid failed: %v", err)
	}
	if err := VerifyMeta(blk[:], KindMap); err == nil {
		t.Fatal("expected error for wrong block kind")
	}
	blk[100] ^= 0xFF
	if err := VerifyMeta(blk[:], KindRoot); err == nil {
		t.Fatal("expected CRC mismatch after bit flip")
	}
}

func TestHeadEncodeDecodeRoundTrip(t *testing.T) {
	want := &Head{
		Gen:      7,
		Seq:      19,
		HeadRoot: 120,
		TopRoot:  120,
		FileHWM:  125,
		RootList: 121,
		NRoots:   3,
		MaxTLI:   2,
		LastGen:  7,
	}
	raw := EncodeHead(want)
	got, err := DecodeHead(raw[:])
	if err != nil {
		t.Fatalf("DecodeHead: %v", err)
	}
	if got.Seq != want.Seq || got.HeadRoot != want.HeadRoot ||
		got.FileHWM != want.FileHWM || got.RootList != want.RootList ||
		got.NRoots != want.NRoots || got.MaxTLI != want.MaxTLI ||
		got.LastGen != want.LastGen || got.Gen != want.Gen {
		t.Fatalf("mismatch: got %+v, want %+v", got, want)
	}
}

// buildSyntheticPGTR creates a minimal valid v4 .pgtr file with 2 roots for testing WalkDelta & ABA.
func buildSyntheticPGTR(t *testing.T, path string, includeRoot1 bool, reuseBlkForRoot2 bool) {
	t.Helper()
	// Layout:
	// 0,1: PfHead
	// 2: page A (shared or reused)
	// 3: page B (only root 1)
	// 4: PfMap for root 1 (ptrs: [2, 3])
	// 5: PfDir for root 1 (level 0, ptr: [4])
	// 6: fork_stream for root 1
	// 7: file chunk (small file)
	// 8: file_stream for root 1 (and root 2)
	// 9: PfRoot 1 (gen=1)
	// 10: page C (or if reuseBlkForRoot2, reuse blk 3!)
	// 11: PfMap for root 2 (ptrs: [2, page2Blk])
	// 12: PfDir for root 2
	// 13: fork_stream for root 2
	// 14: PfRoot 2 (gen=2)
	// 15: root_list
	const hwm = 16
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(hwm * BlckSz); err != nil {
		t.Fatal(err)
	}
	writeBlk := func(blk uint32, data []byte) {
		if _, err := f.WriteAt(data, int64(blk)*BlckSz); err != nil {
			t.Fatal(err)
		}
	}
	makePage := func(fill byte) []byte {
		b := make([]byte, BlckSz)
		for i := range b {
			b[i] = fill
		}
		return b
	}
	makeMap := func(gen uint64, ptrs ...uint32) []byte {
		b := make([]byte, BlckSz)
		for i, p := range ptrs {
			binary.LittleEndian.PutUint32(b[16+i*4:], p)
		}
		SealMeta(b, KindMap, gen)
		return b
	}
	makeDir := func(gen uint64, maps ...uint32) []byte {
		b := make([]byte, BlckSz)
		binary.LittleEndian.PutUint32(b[16:20], uint32(len(maps)))
		binary.LittleEndian.PutUint32(b[20:24], 0) // level 0
		for i, m := range maps {
			binary.LittleEndian.PutUint32(b[24+i*4:], m)
		}
		SealMeta(b, KindDir, gen)
		return b
	}
	makeForkRec := func(nblocks, dirblk uint32) []byte {
		b := make([]byte, ForkRecSize)
		binary.LittleEndian.PutUint32(b[0:4], 1663)
		binary.LittleEndian.PutUint32(b[4:8], 5)
		binary.LittleEndian.PutUint32(b[8:12], 16384)
		binary.LittleEndian.PutUint32(b[16:20], nblocks)
		binary.LittleEndian.PutUint32(b[20:24], dirblk)
		return b
	}
	makeFileRec := func(name string, chunkBlk uint32) []byte {
		b := make([]byte, FileRecSize+len(name)+ChunkSize)
		binary.LittleEndian.PutUint16(b[0:2], uint16(len(name)))
		b[2] = 1 // PF_FILE_REG
		binary.LittleEndian.PutUint32(b[4:8], 0o600)
		binary.LittleEndian.PutUint64(b[8:16], 100)
		binary.LittleEndian.PutUint32(b[16:20], 1) // nchunks
		copy(b[FileRecSize:], name)
		binary.LittleEndian.PutUint32(b[FileRecSize+len(name):], chunkBlk)
		return b
	}
	makeRoot := func(gen uint64, prev, forkStream, fileStream uint32) []byte {
		b := make([]byte, BlckSz)
		binary.LittleEndian.PutUint32(b[16:20], prev)
		binary.LittleEndian.PutUint32(b[64:68], hwm)
		binary.LittleEndian.PutUint32(b[68:72], forkStream)
		binary.LittleEndian.PutUint32(b[72:76], fileStream)
		binary.LittleEndian.PutUint32(b[76:80], 1) // nforks
		binary.LittleEndian.PutUint32(b[80:84], 1) // nfiles
		SealMeta(b, KindRoot, gen)
		return b
	}

	writeBlk(2, makePage('A'))
	writeBlk(3, makePage('B'))
	writeBlk(4, makeMap(1, 2, 3))
	writeBlk(5, makeDir(1, 4))
	fs1 := EncodeStreamBlock(makeForkRec(2, 5), 0, 1)
	writeBlk(6, fs1[:])
	writeBlk(7, makePage('F'))
	fls := EncodeStreamBlock(makeFileRec("PG_VERSION", 7), 0, 1)
	writeBlk(8, fls[:])
	writeBlk(9, makeRoot(1, 0, 6, 8))

	page2Blk := uint32(10)
	if reuseBlkForRoot2 {
		page2Blk = 3
		writeBlk(3, makePage('Z')) // ABA overwrite of block 3!
	} else {
		writeBlk(10, makePage('C'))
	}
	writeBlk(11, makeMap(2, 2, page2Blk))
	writeBlk(12, makeDir(2, 11))
	fs2 := EncodeStreamBlock(makeForkRec(2, 12), 0, 2)
	writeBlk(13, fs2[:])
	writeBlk(14, makeRoot(2, 9, 13, 8))

	var listPayload []byte
	e2 := EncodeRootEnt(RootEnt{Blk: 14, Prev: 9, Gen: 2, TimeUS: 2000})
	listPayload = append(listPayload, e2[:]...)
	nroots := uint32(1)
	if includeRoot1 {
		e1 := EncodeRootEnt(RootEnt{Blk: 9, Prev: 0, Gen: 1, TimeUS: 1000})
		listPayload = append(listPayload, e1[:]...)
		nroots = 2
	}
	lb := EncodeStreamBlock(listPayload, 0, 2)
	writeBlk(15, lb[:])

	h := &Head{
		Gen:      2,
		Seq:      5,
		HeadRoot: 14,
		TopRoot:  14,
		FileHWM:  hwm,
		RootList: 15,
		NRoots:   nroots,
		MaxTLI:   1,
		LastGen:  2,
	}
	hb := EncodeHead(h)
	writeBlk(0, hb[:])
	writeBlk(1, hb[:])
}

func TestWalkDeltaAndABASafety(t *testing.T) {
	dir := t.TempDir()

	// Case 1: Root 1 survives alongside Root 2 -> Root 1's blocks are Reusable; only Root 2's new blocks are Delta.
	p1 := filepath.Join(dir, "both.pgtr")
	buildSyntheticPGTR(t, p1, true, false)
	c, err := Open(p1)
	if err != nil {
		t.Fatal(err)
	}
	h, err := c.BestHead()
	if err != nil {
		t.Fatal(err)
	}
	known := map[uint64]uint32{1: 9}
	w, err := c.WalkDelta(h, known)
	c.Close()
	if err != nil {
		t.Fatal(err)
	}
	deltaSet := make(map[uint32]bool)
	for _, b := range w.Delta {
		deltaSet[b] = true
	}
	if deltaSet[2] || deltaSet[7] || deltaSet[8] {
		t.Fatalf("shared blocks 2,7,8 from surviving root 1 should be reusable, not in delta: %v", w.Delta)
	}
	if !deltaSet[10] || !deltaSet[11] || !deltaSet[14] || !deltaSet[15] {
		t.Fatalf("root 2 new blocks 10,11,14,15 must be in delta: %v", w.Delta)
	}

	// Case 2: Root 1 was DROPPED and block 3 was REUSED by Root 2 (ABA!).
	// Because Root 1 is no longer in root_list, known={1:9} matches nothing,
	// so block 3 MUST appear in Delta and NOT in Reusable!
	p2 := filepath.Join(dir, "aba.pgtr")
	buildSyntheticPGTR(t, p2, false, true)
	c2, err := Open(p2)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := c2.BestHead()
	if err != nil {
		t.Fatal(err)
	}
	w2, err := c2.WalkDelta(h2, known)
	c2.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(w2.Reusable) != 0 {
		t.Fatalf("when root 1 is dropped, reusable must be empty, got %v", w2.Reusable)
	}
	found3 := false
	for _, b := range w2.Delta {
		if b == 3 {
			found3 = true
		}
	}
	if !found3 {
		t.Fatalf("reused block 3 MUST be in Delta (ABA safety), got delta=%v", w2.Delta)
	}
}

func TestWalkLevel1IndirectDir(t *testing.T) {
	// Layout with a level-1 (2-level indirect) PfDir:
	// 0,1: PfHead
	// 2: relation page 0
	// 3: relation page 1
	// 4: PfMap (ptrs: [2, 3])
	// 5: child PfDir (level 0, ptr: [4])
	// 6: parent PfDir (level 1, ptr: [5])
	// 7: fork_stream (nblocks=2, dirblk=6)
	// 8: PfRoot 1 (gen=1, fork_stream=7, file_stream=0)
	// 9: root_list
	const hwm = 10
	p := filepath.Join(t.TempDir(), "level1.pgtr")
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Truncate(hwm * BlckSz)
	writeBlk := func(blk uint32, b []byte) {
		if _, err := f.WriteAt(b, int64(blk)*BlckSz); err != nil {
			t.Fatal(err)
		}
	}

	writeBlk(2, make([]byte, BlckSz))
	writeBlk(3, make([]byte, BlckSz))

	mblk := make([]byte, BlckSz)
	binary.LittleEndian.PutUint32(mblk[16:20], 2)
	binary.LittleEndian.PutUint32(mblk[20:24], 3)
	SealMeta(mblk, KindMap, 1)
	writeBlk(4, mblk)

	childDir := make([]byte, BlckSz)
	binary.LittleEndian.PutUint32(childDir[16:20], 1) // count
	binary.LittleEndian.PutUint32(childDir[20:24], 0) // level 0
	binary.LittleEndian.PutUint32(childDir[24:28], 4) // PfMap blk 4
	SealMeta(childDir, KindDir, 1)
	writeBlk(5, childDir)

	parentDir := make([]byte, BlckSz)
	binary.LittleEndian.PutUint32(parentDir[16:20], 1) // count
	binary.LittleEndian.PutUint32(parentDir[20:24], 1) // level 1 (2-level indirect)
	binary.LittleEndian.PutUint32(parentDir[24:28], 5) // child PfDir blk 5
	SealMeta(parentDir, KindDir, 1)
	writeBlk(6, parentDir)

	frec := make([]byte, ForkRecSize)
	binary.LittleEndian.PutUint32(frec[0:4], 1663)
	binary.LittleEndian.PutUint32(frec[4:8], 5)
	binary.LittleEndian.PutUint32(frec[8:12], 16384)
	binary.LittleEndian.PutUint32(frec[16:20], 2) // nblocks
	binary.LittleEndian.PutUint32(frec[20:24], 6) // level-1 dirblk
	fs := EncodeStreamBlock(frec, 0, 1)
	writeBlk(7, fs[:])

	rblk := make([]byte, BlckSz)
	binary.LittleEndian.PutUint32(rblk[64:68], hwm)
	binary.LittleEndian.PutUint32(rblk[68:72], 7) // fork_stream
	binary.LittleEndian.PutUint32(rblk[76:80], 1) // nforks
	SealMeta(rblk, KindRoot, 1)
	writeBlk(8, rblk)

	e1 := EncodeRootEnt(RootEnt{Blk: 8, Gen: 1, TimeUS: 1000})
	lb := EncodeStreamBlock(e1[:], 0, 1)
	writeBlk(9, lb[:])

	hb := EncodeHead(&Head{
		Gen: 1, Seq: 2, HeadRoot: 8, TopRoot: 8,
		FileHWM: hwm, RootList: 9, NRoots: 1, MaxTLI: 1, LastGen: 1,
	})
	writeBlk(0, hb[:])
	writeBlk(1, hb[:])
	f.Close()

	c, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	h, err := c.BestHead()
	if err != nil {
		t.Fatal(err)
	}
	w, err := c.WalkAll(h)
	if err != nil {
		t.Fatalf("WalkAll level-1 dir: %v", err)
	}
	// Every block 2..9 must be discovered!
	if len(w.Blocks) != 8 {
		t.Fatalf("expected 8 reachable blocks [2..9], got %v", w.Blocks)
	}
	for i, want := range []uint32{2, 3, 4, 5, 6, 7, 8, 9} {
		if w.Blocks[i] != want {
			t.Fatalf("blocks[%d] = %d, want %d (all=%v)", i, w.Blocks[i], want, w.Blocks)
		}
	}
}
