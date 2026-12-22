package picr

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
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
//	  peer key bytes  UTF-8, at most 1024 bytes
//	  level           uint8
//	  binding         uint8 (0 or 1)
//	  last_refreshed  uint64le
//	  suite tag       uint8 (0 absent, 1 present)
//	  suite           uint16le, only when the tag is 1
//	crc32             uint32le, IEEE CRC-32 over every preceding byte
//
// Keys are written in strictly ascending UTF-8 byte order.
const PinSnapshotVersion uint32 = 1

const (
	// MaxPinSnapshotBytes is the maximum accepted snapshot file size: 64 MiB.
	MaxPinSnapshotBytes int64 = 64 * 1024 * 1024
	// MaxPinSnapshotKeyBytes is the maximum accepted UTF-8 peer-key length.
	MaxPinSnapshotKeyBytes uint64 = 1024

	pinSnapshotMagic      = "PICRPINS"
	pinSnapshotTagNoSuite = byte(0)
	pinSnapshotTagSuite   = byte(1)
	pinSnapshotHeaderLen  = 8 + 4 + 8
	pinSnapshotCRCLen     = 4
	pinSnapshotMinRecord  = 8 + 1 + 1 + 8 + 1
)

func pinSnapshotCorrupt(path, reason string) error {
	return &PinSnapshotCorruptError{Path: path, Reason: reason}
}

func marshalPinSnapshot(path string, pins map[string]Pin) ([]byte, error) {
	size := int64(pinSnapshotHeaderLen + pinSnapshotCRCLen)
	for peer, pin := range pins {
		if !utf8.ValidString(peer) {
			return nil, fmt.Errorf("pin snapshot %s cannot encode peer key that is not valid UTF-8", path)
		}
		if uint64(len(peer)) > MaxPinSnapshotKeyBytes {
			return nil, pinSnapshotCorrupt(path, "key_too_long")
		}
		size += int64(pinSnapshotMinRecord + len(peer))
		if pin.LastSuite != nil {
			size += 2
		}
	}
	if size > MaxPinSnapshotBytes {
		return nil, &PinSnapshotTooLargeError{Path: path, Size: size}
	}
	peers := make([]string, 0, len(pins))
	for peer := range pins {
		peers = append(peers, peer)
	}
	sort.Strings(peers)

	out := make([]byte, 0, size)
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
	out = binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(out))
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

func snapshotTruncated(path string) error {
	return pinSnapshotCorrupt(path, "truncated")
}

func decodePinSnapshotBody(path string, input []byte, now Time, capacity int) (map[string]Pin, int, error) {
	reader := &pinSnapshotReader{input: input}
	magic, ok := reader.take(len(pinSnapshotMagic))
	if !ok {
		return nil, 0, snapshotTruncated(path)
	}
	if string(magic) != pinSnapshotMagic {
		return nil, 0, pinSnapshotCorrupt(path, "bad_magic")
	}
	version, ok := reader.uint32()
	if !ok {
		return nil, 0, snapshotTruncated(path)
	}
	if version != PinSnapshotVersion {
		return nil, 0, &PinSnapshotUnsupportedVersionError{Path: path, Version: version}
	}
	count, ok := reader.uint64()
	if !ok {
		return nil, 0, snapshotTruncated(path)
	}
	// Every record carries at least its key length, level, binding,
	// timestamp, and suite tag. This bound keeps a corrupt count from
	// sizing a large allocation before the input itself is checked.
	if count > uint64(reader.remaining()/pinSnapshotMinRecord) {
		return nil, 0, pinSnapshotCorrupt(path, "count_over_remaining")
	}
	if count > uint64(capacity) {
		return nil, 0, pinSnapshotCorrupt(path, "count_over_capacity")
	}

	pins := make(map[string]Pin, int(count))
	var previousKey []byte
	hasPreviousKey := false
	clampedRecords := 0
	for index := uint64(0); index < count; index++ {
		keyLength, ok := reader.uint64()
		if !ok {
			return nil, 0, snapshotTruncated(path)
		}
		if keyLength > MaxPinSnapshotKeyBytes {
			return nil, 0, pinSnapshotCorrupt(path, "key_too_long")
		}
		if keyLength > uint64(reader.remaining()) {
			return nil, 0, pinSnapshotCorrupt(path, "truncated")
		}
		keyBytes, ok := reader.take(int(keyLength))
		if !ok {
			return nil, 0, pinSnapshotCorrupt(path, "truncated")
		}
		if hasPreviousKey && bytes.Compare(keyBytes, previousKey) <= 0 {
			return nil, 0, pinSnapshotCorrupt(path, "unsorted")
		}
		previousKey = keyBytes
		hasPreviousKey = true
		if !utf8.Valid(keyBytes) {
			return nil, 0, pinSnapshotCorrupt(path, "invalid_utf8")
		}
		peer := string(keyBytes)

		level, ok := reader.uint8()
		if !ok {
			return nil, 0, snapshotTruncated(path)
		}
		bindingByte, ok := reader.uint8()
		if !ok {
			return nil, 0, snapshotTruncated(path)
		}
		var binding bool
		switch bindingByte {
		case 0:
			binding = false
		case 1:
			binding = true
		default:
			return nil, 0, pinSnapshotCorrupt(path, "binding_not_boolean")
		}
		lastRefreshed, ok := reader.uint64()
		if !ok {
			return nil, 0, snapshotTruncated(path)
		}
		suiteTag, ok := reader.uint8()
		if !ok {
			return nil, 0, snapshotTruncated(path)
		}
		var lastSuite *SuiteID
		switch suiteTag {
		case pinSnapshotTagNoSuite:
		case pinSnapshotTagSuite:
			suite, ok := reader.uint16()
			if !ok {
				return nil, 0, snapshotTruncated(path)
			}
			lastSuite = cloneSuiteID(&suite)
		default:
			return nil, 0, pinSnapshotCorrupt(path, "invalid_suite_tag")
		}

		if level > MaxPQLevel {
			return nil, 0, pinSnapshotCorrupt(path, "level_above_maximum")
		}
		if level == 0 && !binding {
			return nil, 0, pinSnapshotCorrupt(path, "no_evidence")
		}
		if lastRefreshed > now {
			lastRefreshed = now
			clampedRecords++
		}
		pins[peer] = Pin{
			Level:         level,
			Binding:       binding,
			LastRefreshed: lastRefreshed,
			LastSuite:     lastSuite,
		}
	}
	if reader.remaining() != 0 {
		return nil, 0, pinSnapshotCorrupt(path, "trailing_bytes")
	}
	return pins, clampedRecords, nil
}

func decodePinSnapshot(path string, input []byte, now Time, capacity int) (map[string]Pin, int, error) {
	if len(input) < pinSnapshotHeaderLen+pinSnapshotCRCLen {
		return nil, 0, snapshotTruncated(path)
	}
	bodyLen := len(input) - pinSnapshotCRCLen
	wantCRC := binary.LittleEndian.Uint32(input[bodyLen:])
	if crc32.ChecksumIEEE(input[:bodyLen]) != wantCRC {
		return nil, 0, pinSnapshotCorrupt(path, "checksum_mismatch")
	}
	return decodePinSnapshotBody(path, input[:bodyLen], now, capacity)
}

func writeAndSyncSnapshot(file *os.File, data []byte) error {
	writer := bufio.NewWriter(file)
	if _, err := writer.Write(data); err != nil {
		return err
	}
	if err := writer.Flush(); err != nil {
		return err
	}
	return file.Sync()
}

func writePinSnapshotAtomic(path string, data []byte) error {
	// Split leaves symlink/.. intact so the OS resolves the same parent
	// for temporary creation, rename and directory sync.
	dir, base := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	file, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return err
	}
	temp := file.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = file.Close()
			_ = os.Remove(temp)
		}
	}()
	// CreateTemp's mode is filtered by umask, including the owner bits.
	if err := file.Chmod(0o600); err != nil {
		return err
	}

	if err := writeAndSyncSnapshot(file, data); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		return err
	}

	renamed = true

	// Best-effort directory durability. Opening or syncing a directory is
	// not portable, but where supported it covers the rename itself.
	if directory, err := os.Open(dir); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	return nil
}

func readPinSnapshotFile(path string) ([]byte, error) {
	// Opening a FIFO for reading blocks until a writer appears, so the
	// handle check below would never run. Reject what is already known not
	// to be a regular file first. The check on the open handle stays
	// authoritative, and a stat failure is left for the open to report.
	if info, err := os.Stat(path); err == nil && !info.Mode().IsRegular() {
		return nil, &PinSnapshotNotRegularFileError{Path: path}
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, &PinSnapshotNotRegularFileError{Path: path}
	}
	if info.Size() > MaxPinSnapshotBytes {
		return nil, &PinSnapshotTooLargeError{Path: path, Size: info.Size()}
	}
	input, err := io.ReadAll(io.LimitReader(file, MaxPinSnapshotBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(input)) > MaxPinSnapshotBytes {
		return nil, &PinSnapshotTooLargeError{Path: path, Size: int64(len(input))}
	}
	return input, nil
}

// SavePinStore atomically saves all learned records in store to path.
// Static pins are operator configuration and are not part of the learned
// pin snapshot. The write first goes to a unique mode-0600 temporary file
// in the target directory, is flushed and fsynced, and is then renamed
// over path. The rename replaces the target itself, including a symlink,
// and the new file's 0600 mode replaces the old file's mode. A failure
// before or during the rename removes the temporary file and leaves any
// prior snapshot untouched.
//
// PinStore itself is not synchronized. If the store can be mutated
// concurrently, the caller must hold the same lock it uses for every
// other PinStore call while SavePinStore reads the records.
func SavePinStore(path string, store *PinStore[string]) error {
	if store == nil {
		return errors.New("cannot save a nil pin store")
	}
	data, err := marshalPinSnapshot(path, store.pins)
	if err != nil {
		return err
	}
	return writePinSnapshotAtomic(path, data)
}

// PinStoreLoadReport is the result metadata for a pin snapshot load.
type PinStoreLoadReport struct {
	Store *PinStore[string]
	// ClampedRecords counts records whose future LastRefreshed timestamps
	// were clamped to the caller-supplied now value.
	ClampedRecords int
}

// LoadPinStore loads a learned-pin snapshot from path into a fresh store.
// It is the convenience form of LoadPinStoreWithReport that discards load
// metadata.
func LoadPinStore(path string, policy PinPolicy, now Time) (*PinStore[string], error) {
	report, err := LoadPinStoreWithReport(path, policy, now)
	if err != nil {
		return nil, err
	}
	return report.Store, nil
}

// LoadPinStoreWithReport loads a learned-pin snapshot from path into a
// fresh store and returns validation metadata. The checksum is verified
// before the complete file is parsed and validated, so corrupt, truncated,
// malformed, wrong-version, over-capacity, unsorted, or impossible records
// reject the load without producing a partially restored store. Records
// with LastRefreshed after now are clamped to now and counted in the
// report. A missing file is reported by the underlying filesystem error
// and matches errors.Is(err, fs.ErrNotExist). Static pins are configuration
// and are not restored.
func LoadPinStoreWithReport(path string, policy PinPolicy, now Time) (*PinStoreLoadReport, error) {
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	input, err := readPinSnapshotFile(path)
	if err != nil {
		return nil, err
	}
	pins, clampedRecords, err := decodePinSnapshot(path, input, now, policy.Capacity)
	if err != nil {
		return nil, err
	}
	store, err := NewPinStore[string](policy)
	if err != nil {
		return nil, err
	}
	for peer, pin := range pins {
		if !store.Restore(peer, pin, now) {
			return nil, pinSnapshotCorrupt(path, "validated_rejected")
		}
	}
	return &PinStoreLoadReport{Store: store, ClampedRecords: clampedRecords}, nil
}
