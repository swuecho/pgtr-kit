package pgtr

import (
	"encoding/binary"
	"fmt"
	"sort"
)

// WalkResult holds the snapshot metadata and exact set of reachable blocks (>= 2)
// referenced by a PfHead and all of its kept roots.
type WalkResult struct {
	Head     *Head
	Roots    []RootEnt
	Blocks   []uint32 // all reachable blocks (Reusable ∪ Delta), ascending
	Reusable []uint32 // blocks guaranteed identical to previous manifest, ascending
	Delta    []uint32 // blocks that must be uploaded, ascending
}

// WalkAll walks every kept root in h with no prior known roots.
func (c *Container) WalkAll(h *Head) (*WalkResult, error) {
	return c.WalkDelta(h, nil)
}

// WalkDelta walks every kept root in h. Roots whose (gen, blk) appear in
// knownRoots are walked first so their blocks are marked Reusable (guaranteed
// never freed/reused since the previous snapshot); new roots and the new
// root_list stream are walked second so only newly allocated or reused blocks
// land in Delta.
func (c *Container) WalkDelta(h *Head, knownRoots map[uint64]uint32) (*WalkResult, error) {
	hwm := h.FileHWM
	bits := make([]uint64, (hwm+63)/64)
	reuseBits := make([]uint64, (hwm+63)/64)

	inReusePhase := false
	mark := func(blk uint32) (already bool, err error) {
		if blk < 2 || blk >= hwm {
			return false, fmt.Errorf("block %d out of range [2, %d)", blk, hwm)
		}
		word := blk >> 6
		mask := uint64(1) << (blk & 63)
		if bits[word]&mask != 0 {
			return true, nil
		}
		bits[word] |= mask
		if inReusePhase {
			reuseBits[word] |= mask
		}
		return false, nil
	}

	ents, listBlks, err := c.ReadRootList(h)
	if err != nil {
		return nil, fmt.Errorf("read root list: %w", err)
	}

	var buf [BlckSz]byte
	var mapBuf [BlckSz]byte
	var childBuf [BlckSz]byte

	walkMap := func(mapBlk uint32, rem *uint32) error {
		seen, err := mark(mapBlk)
		if err != nil {
			return err
		}
		cnt := *rem
		if cnt > MapEntries {
			cnt = MapEntries
		}
		*rem -= cnt
		if seen {
			return nil
		}
		if err := c.ReadBlock(mapBlk, mapBuf[:]); err != nil {
			return err
		}
		if err := VerifyMeta(mapBuf[:], KindMap); err != nil {
			return fmt.Errorf("map block %d: %w", mapBlk, err)
		}
		for i := uint32(0); i < cnt; i++ {
			ptr := binary.LittleEndian.Uint32(mapBuf[16+i*4 : 20+i*4])
			if ptr == 0 {
				continue
			}
			if _, err := mark(ptr); err != nil {
				return err
			}
		}
		return nil
	}

	walkDir := func(dirBlk uint32, nblocks uint32) error {
		if nblocks == 0 {
			return nil
		}
		seen, err := mark(dirBlk)
		if err != nil {
			return err
		}
		if seen {
			return nil
		}
		if err := c.ReadBlock(dirBlk, buf[:]); err != nil {
			return err
		}
		if err := VerifyMeta(buf[:], KindDir); err != nil {
			return fmt.Errorf("dir block %d: %w", dirBlk, err)
		}
		count := binary.LittleEndian.Uint32(buf[16:20])
		level := binary.LittleEndian.Uint32(buf[20:24])
		if count > DirEntries {
			return fmt.Errorf("dir block %d: count %d > %d", dirBlk, count, DirEntries)
		}
		rem := nblocks
		switch level {
		case 0:
			for m := uint32(0); m < count && rem > 0; m++ {
				mblk := binary.LittleEndian.Uint32(buf[24+m*4 : 28+m*4])
				if err := walkMap(mblk, &rem); err != nil {
					return err
				}
			}
		case 1:
			for ci := uint32(0); ci < count && rem > 0; ci++ {
				cblk := binary.LittleEndian.Uint32(buf[24+ci*4 : 28+ci*4])
				cseen, err := mark(cblk)
				if err != nil {
					return err
				}
				if cseen {
					span := uint64(DirEntries) * uint64(MapEntries)
					if uint64(rem) <= span {
						rem = 0
					} else {
						rem -= uint32(span)
					}
					continue
				}
				if err := c.ReadBlock(cblk, childBuf[:]); err != nil {
					return err
				}
				if err := VerifyMeta(childBuf[:], KindDir); err != nil {
					return fmt.Errorf("child dir block %d: %w", cblk, err)
				}
				ccount := binary.LittleEndian.Uint32(childBuf[16:20])
				if ccount > DirEntries {
					return fmt.Errorf("child dir block %d: count %d", cblk, ccount)
				}
				for m := uint32(0); m < ccount && rem > 0; m++ {
					mblk := binary.LittleEndian.Uint32(childBuf[24+m*4 : 28+m*4])
					if err := walkMap(mblk, &rem); err != nil {
						return err
					}
				}
			}
		default:
			return fmt.Errorf("dir block %d: unsupported level %d", dirBlk, level)
		}
		return nil
	}

	walkRoot := func(ent RootEnt) error {
		if _, err := mark(ent.Blk); err != nil {
			return err
		}
		if err := c.ReadBlock(ent.Blk, buf[:]); err != nil {
			return err
		}
		root, err := DecodeRoot(buf[:])
		if err != nil {
			return fmt.Errorf("root block %d: %w", ent.Blk, err)
		}

		forkData, forkBlks, err := c.ReadStream(root.ForkStream, hwm)
		if err != nil {
			return fmt.Errorf("root %d fork stream: %w", root.Gen, err)
		}
		for _, b := range forkBlks {
			if _, err := mark(b); err != nil {
				return err
			}
		}
		if len(forkData) != int(root.NForks)*ForkRecSize {
			return fmt.Errorf("root %d: fork stream length mismatch", root.Gen)
		}
		for i := uint32(0); i < root.NForks; i++ {
			off := int(i) * ForkRecSize
			nblocks := binary.LittleEndian.Uint32(forkData[off+16 : off+20])
			dirblk := binary.LittleEndian.Uint32(forkData[off+20 : off+24])
			if nblocks > 0 {
				if err := walkDir(dirblk, nblocks); err != nil {
					return fmt.Errorf("root %d fork %d: %w", root.Gen, i, err)
				}
			}
		}

		fileData, fileBlks, err := c.ReadStream(root.FileStream, hwm)
		if err != nil {
			return fmt.Errorf("root %d file stream: %w", root.Gen, err)
		}
		for _, b := range fileBlks {
			if _, err := mark(b); err != nil {
				return err
			}
		}
		chunks, err := ParseFileStreamChunks(fileData)
		if err != nil {
			return fmt.Errorf("root %d file stream: %w", root.Gen, err)
		}
		for _, ptr := range chunks {
			if _, err := mark(ptr); err != nil {
				return fmt.Errorf("root %d file chunk: %w", root.Gen, err)
			}
		}
		return nil
	}

	if len(knownRoots) > 0 {
		inReusePhase = true
		for _, ent := range ents {
			if prevBlk, ok := knownRoots[ent.Gen]; ok && prevBlk == ent.Blk {
				if err := walkRoot(ent); err != nil {
					return nil, err
				}
			}
		}
		inReusePhase = false
	}

	for _, b := range listBlks {
		if _, err := mark(b); err != nil {
			return nil, err
		}
	}
	for _, ent := range ents {
		if len(knownRoots) > 0 {
			if prevBlk, ok := knownRoots[ent.Gen]; ok && prevBlk == ent.Blk {
				continue
			}
		}
		if err := walkRoot(ent); err != nil {
			return nil, err
		}
	}

	var blocks, reusable, delta []uint32
	for w, word := range bits {
		if word == 0 {
			continue
		}
		rword := reuseBits[w]
		base := uint32(w) << 6
		for bit := uint32(0); bit < 64; bit++ {
			m := uint64(1) << bit
			if word&m != 0 {
				b := base + bit
				blocks = append(blocks, b)
				if rword&m != 0 {
					reusable = append(reusable, b)
				} else {
					delta = append(delta, b)
				}
			}
		}
	}
	sort.Slice(blocks, func(i, j int) bool { return blocks[i] < blocks[j] })
	return &WalkResult{
		Head:     h,
		Roots:    ents,
		Blocks:   blocks,
		Reusable: reusable,
		Delta:    delta,
	}, nil
}
