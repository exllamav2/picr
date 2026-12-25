package picr

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"time"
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

// PinSnapshotStamp identifies the content of a snapshot by its length and its
// checksum. The zero value belongs to no snapshot.
type PinSnapshotStamp struct {
	size     int64
	checksum uint32
}

func stampPinSnapshot(data []byte) PinSnapshotStamp {
	return PinSnapshotStamp{
		size:     int64(len(data)),
		checksum: binary.LittleEndian.Uint32(data[len(data)-pinSnapshotCRCLen:]),
	}
}

func pinSnapshotCorrupt(path, reason string) error {
	return &PinSnapshotCorruptError{Path: path, Reason: reason}
}

func marshalPinSnapshot(path string, pins map[string]Pin) ([]byte, error) {
	size := int64(pinSnapshotHeaderLen + pinSnapshotCRCLen)
	for peer, pin := range pins {
		if !utf8.ValidString(peer) {
			return nil, pinSnapshotCorrupt(path, "invalid_utf8")
		}
		if uint64(len(peer)) > MaxPinSnapshotKeyBytes {
			return nil, pinSnapshotCorrupt(path, "key_too_long")
		}
		if pin.Level > MaxPQLevel {
			return nil, pinSnapshotCorrupt(path, "level_above_maximum")
		}
		if pin.Level == 0 && !pin.Binding {
			return nil, pinSnapshotCorrupt(path, "no_evidence")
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

func decodePinSnapshotBody(path string, input []byte, capacity int) (map[string]Pin, error) {
	reader := &pinSnapshotReader{input: input}
	magic, ok := reader.take(len(pinSnapshotMagic))
	if !ok {
		return nil, snapshotTruncated(path)
	}
	if string(magic) != pinSnapshotMagic {
		return nil, pinSnapshotCorrupt(path, "bad_magic")
	}
	version, ok := reader.uint32()
	if !ok {
		return nil, snapshotTruncated(path)
	}
	if version != PinSnapshotVersion {
		return nil, &PinSnapshotUnsupportedVersionError{Path: path, Version: version}
	}
	count, ok := reader.uint64()
	if !ok {
		return nil, snapshotTruncated(path)
	}
	// Every record carries at least its key length, level, binding,
	// timestamp, and suite tag. This bound keeps a corrupt count from
	// sizing a large allocation before the input itself is checked.
	if count > uint64(reader.remaining()/pinSnapshotMinRecord) {
		return nil, pinSnapshotCorrupt(path, "count_over_remaining")
	}
	if count > uint64(capacity) {
		return nil, pinSnapshotCorrupt(path, "count_over_capacity")
	}

	pins := make(map[string]Pin, int(count))
	var previousKey []byte
	hasPreviousKey := false
	for index := uint64(0); index < count; index++ {
		keyLength, ok := reader.uint64()
		if !ok {
			return nil, snapshotTruncated(path)
		}
		if keyLength > MaxPinSnapshotKeyBytes {
			return nil, pinSnapshotCorrupt(path, "key_too_long")
		}
		if keyLength > uint64(reader.remaining()) {
			return nil, pinSnapshotCorrupt(path, "truncated")
		}
		keyBytes, ok := reader.take(int(keyLength))
		if !ok {
			return nil, pinSnapshotCorrupt(path, "truncated")
		}
		if hasPreviousKey && bytes.Compare(keyBytes, previousKey) <= 0 {
			return nil, pinSnapshotCorrupt(path, "unsorted")
		}
		previousKey = keyBytes
		hasPreviousKey = true
		if !utf8.Valid(keyBytes) {
			return nil, pinSnapshotCorrupt(path, "invalid_utf8")
		}
		peer := string(keyBytes)

		level, ok := reader.uint8()
		if !ok {
			return nil, snapshotTruncated(path)
		}
		bindingByte, ok := reader.uint8()
		if !ok {
			return nil, snapshotTruncated(path)
		}
		var binding bool
		switch bindingByte {
		case 0:
			binding = false
		case 1:
			binding = true
		default:
			return nil, pinSnapshotCorrupt(path, "binding_not_boolean")
		}
		lastRefreshed, ok := reader.uint64()
		if !ok {
			return nil, snapshotTruncated(path)
		}
		suiteTag, ok := reader.uint8()
		if !ok {
			return nil, snapshotTruncated(path)
		}
		var lastSuite *SuiteID
		switch suiteTag {
		case pinSnapshotTagNoSuite:
		case pinSnapshotTagSuite:
			suite, ok := reader.uint16()
			if !ok {
				return nil, snapshotTruncated(path)
			}
			lastSuite = cloneSuiteID(&suite)
		default:
			return nil, pinSnapshotCorrupt(path, "invalid_suite_tag")
		}

		if level > MaxPQLevel {
			return nil, pinSnapshotCorrupt(path, "level_above_maximum")
		}
		if level == 0 && !binding {
			return nil, pinSnapshotCorrupt(path, "no_evidence")
		}
		pins[peer] = Pin{
			Level:         level,
			Binding:       binding,
			LastRefreshed: lastRefreshed,
			LastSuite:     lastSuite,
		}
	}
	if reader.remaining() != 0 {
		return nil, pinSnapshotCorrupt(path, "trailing_bytes")
	}
	return pins, nil
}

func decodePinSnapshot(path string, input []byte, capacity int) (map[string]Pin, error) {
	if len(input) < pinSnapshotHeaderLen+pinSnapshotCRCLen {
		return nil, snapshotTruncated(path)
	}
	bodyLen := len(input) - pinSnapshotCRCLen
	wantCRC := binary.LittleEndian.Uint32(input[bodyLen:])
	if crc32.ChecksumIEEE(input[:bodyLen]) != wantCRC {
		return nil, pinSnapshotCorrupt(path, "checksum_mismatch")
	}
	return decodePinSnapshotBody(path, input[:bodyLen], capacity)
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

// checkPinSnapshotStamp fails when path has another content than last. It reads
// the length and the checksum, not the whole file. A missing file is no
// conflict, and neither is any content when last is the zero stamp.
func checkPinSnapshotStamp(path string, last PinSnapshotStamp) error {
	if last == (PinSnapshotStamp{}) {
		return nil
	}
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// Do not open a FIFO, that can block.
	if !info.Mode().IsRegular() || info.Size() != last.size {
		return &PinSnapshotChangedError{Path: path}
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	var checksum [pinSnapshotCRCLen]byte
	_, err = file.ReadAt(checksum[:], last.size-pinSnapshotCRCLen)
	if err != nil && err != io.EOF {
		return err
	}
	if err == io.EOF || binary.LittleEndian.Uint32(checksum[:]) != last.checksum {
		return &PinSnapshotChangedError{Path: path}
	}
	return nil
}

// pinFileVersion tells the versions of path apart by their size and time. Unlike
// the stamp, it needs no right to read the file.
func pinFileVersion(path string) [2]int64 {
	info, err := os.Stat(path)
	if err != nil {
		return [2]int64{}
	}
	return [2]int64{info.Size(), info.ModTime().UnixNano()}
}

// renamePinSnapshot replaces path with temp unless check fails. Windows refuses
// that while another program has one of the two files open, and a virus scanner
// may open every new file for a moment. So there it tries again for about a
// second. It stops when path has changed by then, because another save can have
// put newer pins there.
func renamePinSnapshot(temp, path string, check func() error) error {
	before := pinFileVersion(path)
	for pause := 10 * time.Millisecond; ; pause *= 2 {
		err := check()
		if err == nil {
			err = os.Rename(temp, path)
		}
		if err == nil || runtime.GOOS != "windows" || errors.Is(err, ErrPinSnapshotChanged) || pause > time.Second {
			return err
		}
		time.Sleep(pause)
		if pinFileVersion(path) != before {
			if changed := check(); changed != nil {
				return changed
			}
			return err
		}
	}
}

// writePinSnapshotAtomic replaces path with data unless check fails. It checks
// before it writes anything, and again right before the rename, because
// writing and syncing can take a while.
func writePinSnapshotAtomic(path string, data []byte, check func() error) error {
	// The second check decides about any other error, which can be gone by then.
	if err := check(); errors.Is(err, ErrPinSnapshotChanged) {
		return err
	}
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
	if err := renamePinSnapshot(temp, path, check); err != nil {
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

func readPinSnapshotFile(path string, stat func(string) (os.FileInfo, error)) ([]byte, error) {
	// Opening a FIFO can block before the handle check. If stat fails we
	// cannot rule out a FIFO, so propagate that error without opening.
	before, err := stat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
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

// CreatePinFile creates an empty pin file with mode 0600. Call it once, in the
// step that creates the identity key of the host, and not at every start: a
// host whose file got lost must not go on as if it had never met a peer.
//
// It fails when path exists, also as a link that leads nowhere, and never
// replaces anything. The error then matches fs.ErrExist. When it fails half
// way, it removes what it made.
func CreatePinFile(path string) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		// The path is ours now. SavePins replaces the file as a whole and syncs
		// the directory.
		if err = file.Close(); err == nil {
			_, err = SavePins(path, nil, PinSnapshotStamp{})
		}
		if err != nil {
			_ = os.Remove(path)
		}
	}
	if err != nil {
		return fmt.Errorf("picr cannot create the pin file: %w", err)
	}
	return nil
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
	if store.pins == nil {
		return errors.New("cannot save an uninitialized pin store: use NewPinStore")
	}
	_, err := SavePins(path, store.pins, PinSnapshotStamp{})
	return err
}

// SavePins writes pins to path in the same way as SavePinStore, for hosts and
// tools that have the records but no store. It refuses a record that Restore
// would refuse.
//
// last protects the work of other programs. Pass the stamp of the content that
// pins are based on, as LoadPins or the last SavePins returned it. If path has
// another content by now, SavePins fails with a PinSnapshotChangedError and
// writes nothing. A missing file is written again. The zero stamp replaces
// whatever is there.
//
// SavePins returns the stamp of the new content. With an error it returns last,
// so the result can always be assigned to the variable that last came from.
func SavePins(path string, pins map[string]Pin, last PinSnapshotStamp) (PinSnapshotStamp, error) {
	data, err := marshalPinSnapshot(path, pins)
	if err != nil {
		return last, err
	}
	check := func() error { return checkPinSnapshotStamp(path, last) }
	if err := writePinSnapshotAtomic(path, data, check); err != nil {
		return last, err
	}
	return stampPinSnapshot(data), nil
}

// PinStoreLoadReport is the result metadata for a pin snapshot load.
type PinStoreLoadReport struct {
	Store *PinStore[string]
	// FutureRecords counts records with a LastRefreshed after the supplied
	// now. They are kept as stored. A count above zero means that this clock
	// or the clock of the host that wrote the file was wrong.
	FutureRecords int
}

// LoadPinStore loads a learned-pin snapshot from path into a fresh store.
// The checksum is verified before the complete file is parsed and
// validated, so corrupt, truncated, malformed, wrong-version,
// over-capacity, unsorted, or impossible records reject the load without
// producing a partially restored store. Every timestamp is kept as stored,
// also when it is ahead of the host's clock. A missing file is reported by
// the underlying filesystem error and matches errors.Is(err,
// fs.ErrNotExist). Static pins are configuration and are not restored.
func LoadPinStore(path string, policy PinPolicy) (*PinStore[string], error) {
	store, err := NewPinStore[string](policy)
	if err != nil {
		return nil, err
	}
	pins, _, err := LoadPins(path, policy.Capacity)
	if err != nil {
		return nil, err
	}
	for peer, pin := range pins {
		if !store.Restore(peer, pin) {
			return nil, pinSnapshotCorrupt(path, "validated_rejected")
		}
	}
	return store, nil
}

// LoadPins reads the records of the snapshot at path with the same checks as
// LoadPinStore. More than capacity records are an error. The stamp is for
// SavePins.
func LoadPins(path string, capacity int) (map[string]Pin, PinSnapshotStamp, error) {
	if capacity <= 0 {
		return nil, PinSnapshotStamp{}, &ZeroCapacityError{}
	}
	input, err := readPinSnapshotFile(path, os.Stat)
	if err != nil {
		return nil, PinSnapshotStamp{}, err
	}
	pins, err := decodePinSnapshot(path, input, capacity)
	if err != nil {
		return nil, PinSnapshotStamp{}, err
	}
	return pins, stampPinSnapshot(input), nil
}

// LoadPinStoreWithReport loads a snapshot like LoadPinStore and counts the
// records dated after now, see PinStoreLoadReport.
func LoadPinStoreWithReport(path string, policy PinPolicy, now Time) (*PinStoreLoadReport, error) {
	store, err := LoadPinStore(path, policy)
	if err != nil {
		return nil, err
	}
	report := &PinStoreLoadReport{Store: store}
	for _, pin := range store.pins {
		if pin.LastRefreshed > now {
			report.FutureRecords++
		}
	}
	return report, nil
}
