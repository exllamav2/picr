package picr

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"unicode/utf8"
)

// PinSnapshotVersion is the binary pin-store snapshot format version
// written by this package. The format is shared with the Rust core:
//
//	magic             8 bytes: "PICRPINS"
//	format version    uint32le, currently 1
//	record count      uint64le
//	repeated records:
//	  peer key length uint64le
//	  peer key bytes  UTF-8
//	  level           uint8
//	  binding         uint8 (0 or 1)
//	  last_refreshed  uint64le
//	  suite tag       uint8 (0 absent, 1 present)
//	  suite           uint16le, only when the tag is 1
//
// Keys are written in lexicographic order.
const PinSnapshotVersion uint32 = 1

const (
	pinSnapshotMagic      = "PICRPINS"
	pinSnapshotTagNoSuite = byte(0)
	pinSnapshotTagSuite   = byte(1)
	pinSnapshotMinRecord  = 8 + 1 + 1 + 8 + 1
)

func pinSnapshotCorrupt(path, reason string) error {
	return &PinSnapshotCorruptError{Path: path, Reason: reason}
}

func marshalPinSnapshot(path string, pins map[string]Pin) ([]byte, error) {
	peers := make([]string, 0, len(pins))
	for peer := range pins {
		if !utf8.ValidString(peer) {
			return nil, fmt.Errorf("pin snapshot %s cannot encode peer key that is not valid UTF-8", path)
		}
		peers = append(peers, peer)
	}
	sort.Strings(peers)

	out := make([]byte, 0, 20+len(peers)*pinSnapshotMinRecord)
	out = append(out, pinSnapshotMagic...)
	out = binary.LittleEndian.AppendUint32(out, PinSnapshotVersion)
	out = binary.LittleEndian.AppendUint64(out, uint64(len(peers)))
	for _, peer := range peers {
		pin := pins[peer]
		out = binary.LittleEndian.AppendUint64(out, uint64(len(peer)))
		out = append(out, peer...)
		out = append(out, pin.Level)
		if pin.Binding {
			out = append(out, 1)
		} else {
			out = append(out, 0)
		}
		out = binary.LittleEndian.AppendUint64(out, pin.LastRefreshed)
		if pin.LastSuite == nil {
			out = append(out, pinSnapshotTagNoSuite)
		} else {
			out = append(out, pinSnapshotTagSuite)
			out = binary.LittleEndian.AppendUint16(out, *pin.LastSuite)
		}
	}
	return out, nil
}

type pinSnapshotReader struct {
	input  []byte
	offset int
}

func (r *pinSnapshotReader) remaining() int {
	return len(r.input) - r.offset
}

func (r *pinSnapshotReader) take(length int) ([]byte, bool) {
	if length < 0 || r.remaining() < length {
		return nil, false
	}
	out := r.input[r.offset : r.offset+length]
	r.offset += length
	return out, true
}

func (r *pinSnapshotReader) uint8() (uint8, bool) {
	bytes, ok := r.take(1)
	if !ok {
		return 0, false
	}
	return bytes[0], true
}

func (r *pinSnapshotReader) uint16() (uint16, bool) {
	bytes, ok := r.take(2)
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint16(bytes), true
}

func (r *pinSnapshotReader) uint32() (uint32, bool) {
	bytes, ok := r.take(4)
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint32(bytes), true
}

func (r *pinSnapshotReader) uint64() (uint64, bool) {
	bytes, ok := r.take(8)
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint64(bytes), true
}

func decodePinSnapshot(path string, input []byte, now Time, capacity int) (map[string]Pin, error) {
	reader := &pinSnapshotReader{input: input}
	magic, ok := reader.take(len(pinSnapshotMagic))
	if !ok {
		return nil, pinSnapshotCorrupt(path, "snapshot truncated")
	}
	if string(magic) != pinSnapshotMagic {
		return nil, pinSnapshotCorrupt(path, "bad snapshot magic")
	}
	version, ok := reader.uint32()
	if !ok {
		return nil, pinSnapshotCorrupt(path, "snapshot truncated")
	}
	if version != PinSnapshotVersion {
		return nil, &PinSnapshotUnsupportedVersionError{Path: path, Version: version}
	}
	count, ok := reader.uint64()
	if !ok {
		return nil, pinSnapshotCorrupt(path, "snapshot truncated")
	}
	if count > uint64(capacity) {
		return nil, pinSnapshotCorrupt(path, "record count exceeds pin-store capacity")
	}
	// Every record carries at least its key length, level, binding,
	// timestamp, and suite tag. This bound keeps a corrupt count from
	// sizing a large allocation before the input itself is checked.
	if count > uint64(len(input)/pinSnapshotMinRecord) {
		return nil, pinSnapshotCorrupt(path, "record count exceeds snapshot size")
	}

	pins := make(map[string]Pin, int(count))
	for index := uint64(0); index < count; index++ {
		keyLength, ok := reader.uint64()
		if !ok {
			return nil, pinSnapshotCorrupt(path, "snapshot truncated")
		}
		if keyLength > uint64(reader.remaining()) {
			return nil, pinSnapshotCorrupt(path, "peer key truncated")
		}
		keyBytes, ok := reader.take(int(keyLength))
		if !ok {
			return nil, pinSnapshotCorrupt(path, "peer key truncated")
		}
		if !utf8.Valid(keyBytes) {
			return nil, pinSnapshotCorrupt(path, "peer key is not valid UTF-8")
		}
		peer := string(keyBytes)

		level, ok := reader.uint8()
		if !ok {
			return nil, pinSnapshotCorrupt(path, "snapshot truncated")
		}
		bindingByte, ok := reader.uint8()
		if !ok {
			return nil, pinSnapshotCorrupt(path, "snapshot truncated")
		}
		var binding bool
		switch bindingByte {
		case 0:
			binding = false
		case 1:
			binding = true
		default:
			return nil, pinSnapshotCorrupt(path, "binding flag is not boolean")
		}
		lastRefreshed, ok := reader.uint64()
		if !ok {
			return nil, pinSnapshotCorrupt(path, "snapshot truncated")
		}
		suiteTag, ok := reader.uint8()
		if !ok {
			return nil, pinSnapshotCorrupt(path, "snapshot truncated")
		}
		var lastSuite *SuiteID
		switch suiteTag {
		case pinSnapshotTagNoSuite:
		case pinSnapshotTagSuite:
			suite, ok := reader.uint16()
			if !ok {
				return nil, pinSnapshotCorrupt(path, "snapshot truncated")
			}
			lastSuite = cloneSuiteID(&suite)
		default:
			return nil, pinSnapshotCorrupt(path, "suite tag is invalid")
		}

		if level > MaxPQLevel {
			return nil, pinSnapshotCorrupt(path, "pin level is above the maximum")
		}
		if level == 0 && !binding {
			return nil, pinSnapshotCorrupt(path, "pin carries no evidence")
		}
		if lastRefreshed > now {
			return nil, pinSnapshotCorrupt(path, "pin is refreshed in the future")
		}
		if _, duplicate := pins[peer]; duplicate {
			return nil, pinSnapshotCorrupt(path, "peer key is duplicated")
		}
		pins[peer] = Pin{
			Level:         level,
			Binding:       binding,
			LastRefreshed: lastRefreshed,
			LastSuite:     lastSuite,
		}
	}
	if reader.remaining() != 0 {
		return nil, pinSnapshotCorrupt(path, "trailing bytes after snapshot")
	}
	return pins, nil
}

func writePinSnapshotAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	file, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return err
	}
	temp := file.Name()
	defer func() {
		_ = file.Close()
		_ = os.Remove(temp)
	}()

	writer := bufio.NewWriter(file)
	if _, err := writer.Write(data); err != nil {
		return err
	}
	if err := writer.Flush(); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		return err
	}

	// Best-effort directory durability. Opening or syncing a directory is
	// not portable, but where supported it covers the rename itself.
	if directory, err := os.Open(dir); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	return nil
}

// SavePinStore atomically saves all learned records in store to path.
// Static pins are operator configuration and are not part of the learned
// pin snapshot. The write first goes to a unique temporary file in the
// target directory, is flushed and fsynced, and is then renamed over
// path. A failure before or during the rename removes the temporary file
// and leaves any prior snapshot untouched.
//
// PinStore itself is not synchronized. If the store can be mutated
// concurrently, the caller must hold the same lock it uses for every
// other PinStore call while SavePinStore reads the records.
func SavePinStore(path string, store *PinStore[string]) error {
	if store == nil {
		return errors.New("cannot save a nil pin store")
	}
	data, err := marshalPinSnapshot(path, store.Pins())
	if err != nil {
		return err
	}
	return writePinSnapshotAtomic(path, data)
}

// LoadPinStore loads a learned-pin snapshot from path into a fresh store.
// The complete file is validated before the store is constructed, so
// corrupt, truncated, malformed, wrong-version, over-capacity, or
// impossible records reject the load without producing a partially
// restored store. A missing file is reported by the underlying
// filesystem error and matches errors.Is(err, fs.ErrNotExist). now is
// the host clock value used by Restore validation: records refreshed
// after now are rejected. Static pins are configuration and are not
// restored.
func LoadPinStore(path string, policy PinPolicy, now Time) (*PinStore[string], error) {
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	input, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pins, err := decodePinSnapshot(path, input, now, policy.Capacity)
	if err != nil {
		return nil, err
	}
	store, err := NewPinStore[string](policy)
	if err != nil {
		return nil, err
	}
	for peer, pin := range pins {
		if !store.Restore(peer, pin, now) {
			return nil, pinSnapshotCorrupt(path, "validated snapshot record was rejected")
		}
	}
	return store, nil
}
