package psrp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
)

// MS-PSRP §2.2.4 fragment framing constants.
const (
	FragmentHeaderLength = 21

	fragObjectIDEnd  = 8
	fragIDEnd        = 16
	fragFlagsOffset  = 16
	fragBlobLenStart = 17

	FragmentFlagStart uint8 = 0x01
	FragmentFlagEnd   uint8 = 0x02

	DefaultMaxFragmentSize  = 32 * 1024
	DefaultMaxMessageBytes  = 64 << 20 // 64 MiB (exceeds WinRM default 50 MiB MaxReceivedDataSizePerCommandMB)
	DefaultMaxFragments     = 8192
	DefaultMaxPendingObject = 64
)

// Fragment represents a single MS-PSRP §2.2.4 wire fragment.
type Fragment struct {
	ObjectID   uint64
	FragmentID uint64
	Flags      uint8
	Blob       []byte
}

// MarshalBinary encodes the fragment with its 21-byte big-endian header.
func (f Fragment) MarshalBinary() ([]byte, error) {
	if len(f.Blob) > math.MaxUint32 {
		return nil, fmt.Errorf("fragment blob length %d exceeds uint32", len(f.Blob))
	}
	out := make([]byte, FragmentHeaderLength+len(f.Blob))
	binary.BigEndian.PutUint64(out[0:fragObjectIDEnd], f.ObjectID)
	binary.BigEndian.PutUint64(out[fragObjectIDEnd:fragIDEnd], f.FragmentID)
	out[fragFlagsOffset] = f.Flags
	binary.BigEndian.PutUint32(out[fragBlobLenStart:FragmentHeaderLength], uint32(len(f.Blob))) //nolint:gosec // Bounded by math.MaxUint32 check above.
	copy(out[FragmentHeaderLength:], f.Blob)
	return out, nil
}

// Fragmenter splits outbound PSRP messages into MS-PSRP §2.2.4 fragments bounded
// by maxBlobSize. It is safe for concurrent use.
type Fragmenter struct {
	mu           sync.Mutex
	nextObjectID uint64
	maxBlobSize  int
}

// NewFragmenter constructs a Fragmenter with the given maximum blob bytes per fragment.
// If maxBlobSize <= 0, DefaultMaxFragmentSize is used.
func NewFragmenter(maxBlobSize int) *Fragmenter {
	if maxBlobSize <= 0 {
		maxBlobSize = DefaultMaxFragmentSize
	}
	return &Fragmenter{maxBlobSize: maxBlobSize}
}

// Fragment splits payload into one or more wire-encoded fragments for a single ObjectID.
func (f *Fragmenter) Fragment(payload []byte) ([][]byte, error) {
	if f == nil {
		return nil, errors.New("fragmenter is nil")
	}
	f.mu.Lock()
	f.nextObjectID++
	objectID := f.nextObjectID
	maxBlob := f.maxBlobSize
	f.mu.Unlock()

	if len(payload) == 0 {
		wire, err := (Fragment{
			ObjectID:   objectID,
			FragmentID: 0,
			Flags:      FragmentFlagStart | FragmentFlagEnd,
		}).MarshalBinary()
		if err != nil {
			return nil, err
		}
		return [][]byte{wire}, nil
	}

	count := (len(payload) + maxBlob - 1) / maxBlob
	if count > (math.MaxInt-len(payload))/FragmentHeaderLength {
		return nil, fmt.Errorf("fragmented payload of %d bytes across %d fragments overflows buffer size", len(payload), count)
	}
	backing := make([]byte, count*FragmentHeaderLength+len(payload))
	result := make([][]byte, 0, count)
	offset := 0
	for i := range count {
		start := i * maxBlob
		end := min(start+maxBlob, len(payload))
		blob := payload[start:end]
		if len(blob) > math.MaxUint32 {
			return nil, fmt.Errorf("fragment blob length %d exceeds uint32", len(blob))
		}
		var flags uint8
		if i == 0 {
			flags |= FragmentFlagStart
		}
		if i == count-1 {
			flags |= FragmentFlagEnd
		}
		fragLen := FragmentHeaderLength + len(blob)
		wire := backing[offset : offset+fragLen : offset+fragLen]
		binary.BigEndian.PutUint64(wire[0:8], objectID)
		binary.BigEndian.PutUint64(wire[8:16], uint64(i))
		wire[16] = flags
		binary.BigEndian.PutUint32(wire[17:21], uint32(len(blob))) //nolint:gosec // Bounded by math.MaxUint32 check above.
		copy(wire[FragmentHeaderLength:], blob)
		result = append(result, wire)
		offset += fragLen
	}
	return result, nil
}

type pendingObject struct {
	nextFragmentID uint64
	fragmentCount  int
	totalBytes     int
	chunks         [][]byte
}

// Defragmenter reassembles inbound MS-PSRP §2.2.4 fragment streams into complete
// PSRP message payloads while enforcing strict memory and fragment-count bounds.
type Defragmenter struct {
	mu               sync.Mutex
	maxMessageBytes  int
	maxFragments     int
	maxPendingObject int
	pending          map[uint64]*pendingObject
}

// NewDefragmenter constructs a Defragmenter with the given per-message byte cap.
// If maxMessageBytes <= 0, DefaultMaxMessageBytes (16 MiB) is used.
func NewDefragmenter(maxMessageBytes int) *Defragmenter {
	if maxMessageBytes <= 0 {
		maxMessageBytes = DefaultMaxMessageBytes
	}
	return &Defragmenter{
		maxMessageBytes:  maxMessageBytes,
		maxFragments:     DefaultMaxFragments,
		maxPendingObject: DefaultMaxPendingObject,
		pending:          make(map[uint64]*pendingObject),
	}
}

// Add parses one or more concatenated wire fragments from data and returns any
// completed message payloads in order of completion.
func (d *Defragmenter) Add(data []byte) ([][]byte, error) {
	if d == nil {
		return nil, errors.New("defragmenter is nil")
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	var completed [][]byte
	offset := 0
	for offset < len(data) {
		frag, nextOffset, err := decodeFragmentAt(data, offset)
		if err != nil {
			return nil, err
		}
		offset = nextOffset

		msg, done, err := d.appendFragmentLocked(frag)
		if err != nil {
			return nil, err
		}
		if done {
			completed = append(completed, msg)
		}
	}
	return completed, nil
}

func decodeFragmentAt(data []byte, offset int) (Fragment, int, error) {
	if len(data)-offset < FragmentHeaderLength {
		return Fragment{}, 0, fmt.Errorf("truncated PSRP fragment header: have %d bytes, need %d", len(data)-offset, FragmentHeaderLength)
	}
	hdr := data[offset : offset+FragmentHeaderLength]
	objectID := binary.BigEndian.Uint64(hdr[0:fragObjectIDEnd])
	fragmentID := binary.BigEndian.Uint64(hdr[fragObjectIDEnd:fragIDEnd])
	flags := hdr[fragFlagsOffset]
	if flags&^(FragmentFlagStart|FragmentFlagEnd) != 0 {
		return Fragment{}, 0, fmt.Errorf("invalid PSRP fragment flags 0x%02x", flags)
	}
	blobLen := binary.BigEndian.Uint32(hdr[fragBlobLenStart:FragmentHeaderLength])
	remaining := len(data) - offset - FragmentHeaderLength
	if uint64(blobLen) > uint64(remaining) { //nolint:gosec // remaining is non-negative because len(data)-offset >= FragmentHeaderLength.
		return Fragment{}, 0, fmt.Errorf("truncated PSRP fragment blob: declared %d bytes, have %d", blobLen, remaining)
	}
	blobStart := offset + FragmentHeaderLength
	blobEnd := blobStart + int(blobLen)
	return Fragment{
		ObjectID:   objectID,
		FragmentID: fragmentID,
		Flags:      flags,
		Blob:       data[blobStart:blobEnd],
	}, blobEnd, nil
}

func (d *Defragmenter) appendFragmentLocked(frag Fragment) ([]byte, bool, error) {
	isStart := frag.Flags&FragmentFlagStart != 0
	isEnd := frag.Flags&FragmentFlagEnd != 0

	if isStart && isEnd {
		if frag.FragmentID != 0 {
			return nil, false, fmt.Errorf("single-fragment object %d has non-zero fragment ID %d", frag.ObjectID, frag.FragmentID)
		}
		if len(frag.Blob) > d.maxMessageBytes {
			return nil, false, fmt.Errorf("PSRP message size %d exceeds limit %d", len(frag.Blob), d.maxMessageBytes)
		}
		if _, exists := d.pending[frag.ObjectID]; exists {
			return nil, false, fmt.Errorf("duplicate start fragment for object %d", frag.ObjectID)
		}
		out := make([]byte, len(frag.Blob))
		copy(out, frag.Blob)
		return out, true, nil
	}

	if isStart {
		return nil, false, d.startPendingLocked(frag)
	}
	return d.continuePendingLocked(frag, isEnd)
}

func (d *Defragmenter) startPendingLocked(frag Fragment) error {
	if frag.FragmentID != 0 {
		return fmt.Errorf("start fragment for object %d has non-zero fragment ID %d", frag.ObjectID, frag.FragmentID)
	}
	if _, exists := d.pending[frag.ObjectID]; exists {
		return fmt.Errorf("duplicate start fragment for object %d", frag.ObjectID)
	}
	if len(d.pending) >= d.maxPendingObject {
		return fmt.Errorf("too many concurrent pending PSRP objects (%d)", len(d.pending))
	}
	if len(frag.Blob) > d.maxMessageBytes {
		return fmt.Errorf("PSRP message size %d exceeds limit %d", len(frag.Blob), d.maxMessageBytes)
	}
	chunk := make([]byte, len(frag.Blob))
	copy(chunk, frag.Blob)
	d.pending[frag.ObjectID] = &pendingObject{
		nextFragmentID: 1,
		fragmentCount:  1,
		totalBytes:     len(chunk),
		chunks:         [][]byte{chunk},
	}
	return nil
}

func (d *Defragmenter) continuePendingLocked(frag Fragment, isEnd bool) ([]byte, bool, error) {
	entry, ok := d.pending[frag.ObjectID]
	if !ok {
		return nil, false, fmt.Errorf("unexpected continuation fragment for unknown object %d", frag.ObjectID)
	}
	if frag.FragmentID != entry.nextFragmentID {
		return nil, false, fmt.Errorf("out-of-order fragment for object %d: got %d, want %d", frag.ObjectID, frag.FragmentID, entry.nextFragmentID)
	}
	entry.fragmentCount++
	if entry.fragmentCount > d.maxFragments {
		delete(d.pending, frag.ObjectID)
		return nil, false, fmt.Errorf("PSRP object %d exceeds max fragment count %d", frag.ObjectID, d.maxFragments)
	}
	total := entry.totalBytes + len(frag.Blob)
	if total > d.maxMessageBytes {
		count := entry.fragmentCount
		delete(d.pending, frag.ObjectID)
		return nil, false, fmt.Errorf("PSRP object %d (%d bytes across %d fragments) exceeds max message size %d", frag.ObjectID, total, count, d.maxMessageBytes)
	}
	entry.totalBytes = total
	entry.nextFragmentID++
	if isEnd {
		delete(d.pending, frag.ObjectID)
		// Single exact-size allocation avoids intermediate slice growth on multi-MiB objects.
		out := make([]byte, total)
		pos := 0
		for _, c := range entry.chunks {
			pos += copy(out[pos:], c)
		}
		copy(out[pos:], frag.Blob)
		return out, true, nil
	}
	chunk := make([]byte, len(frag.Blob))
	copy(chunk, frag.Blob)
	entry.chunks = append(entry.chunks, chunk)
	return nil, false, nil
}
