package picr

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"unicode/utf8"
)

func pinSnapshotFuzzInput(input []byte) ([]byte, Time, int, bool) {
	if len(input) == 0 {
		return nil, 1000, 1, false
	}
	flags := input[0]
	payload := input[1:]
	capacity := 1 + int((flags>>2)&0x7)
	now := Time(1000 + uint64(flags>>5)*300)
	useFile := flags&2 != 0
	if flags&1 == 0 {
		return payload, now, capacity, useFile
	}
	out := make([]byte, 0, len(payload)+pinSnapshotCRCLen)
	out = append(out, payload...)
	var checksum [pinSnapshotCRCLen]byte
	binary.LittleEndian.PutUint32(checksum[:], crc32.ChecksumIEEE(payload))
	out = append(out, checksum[:]...)
	return out, now, capacity, useFile
}

func addPinSnapshotFuzzSeed(f *testing.F, flags byte, seed string, stripCRC bool) {
	raw, err := hex.DecodeString(seed)
	if err != nil {
		f.Fatalf("bad pin snapshot seed: %v", err)
	}
	if stripCRC {
		if len(raw) < pinSnapshotCRCLen {
			f.Fatalf("pin snapshot seed too short to strip its CRC")
		}
		raw = raw[:len(raw)-pinSnapshotCRCLen]
		flags |= 1
	}
	input := make([]byte, 0, len(raw)+1)
	input = append(input, flags)
	input = append(input, raw...)
	f.Add(input)
}

func addPinSnapshotFuzzSeeds(f *testing.F) {
	seeds := []string{
		"5049435250494e530100000002000000000000000600000000000000706565722d610301640000000000000001ec110600000000000000706565722d6201005a00000000000000003e79cf82",
		"5049435250494e53010000000000000000000000d0319756",
		"5149435250494e53010000000000000000000000960af033",
		"5049435250494e5363000000000000000000000047c3fe92",
		"5049435250494e530100000002000000000000000600000000000000706565722d610201640000000000000001ec110600000000000000706565722d6201005a00000000000000003e79cf82",
		"5049435250494e530100000000000000000000d03197",
		"5049435250494e53010000000000000000000000d031975600",
	}
	for _, seed := range seeds {
		addPinSnapshotFuzzSeed(f, 28, seed, false)
		addPinSnapshotFuzzSeed(f, 28, seed, true)
	}
	addPinSnapshotFuzzSeed(f, 30, seeds[0], false)
	addPinSnapshotFuzzSeed(f, 30, seeds[1], true)
}

func checkDecodedPinSnapshot(t *testing.T, pins map[string]Pin, clamped int, now Time, capacity int) {
	t.Helper()
	if len(pins) > capacity {
		t.Fatalf("decoded %d records with capacity %d", len(pins), capacity)
	}
	if clamped > len(pins) {
		t.Fatalf("clamped count %d exceeds %d decoded records", clamped, len(pins))
	}
	for peer, pin := range pins {
		if !utf8.ValidString(peer) {
			t.Fatalf("decoded invalid UTF-8 peer key %q", peer)
		}
		if uint64(len(peer)) > MaxPinSnapshotKeyBytes {
			t.Fatalf("decoded oversize peer key of %d bytes", len(peer))
		}
		if pin.Level > MaxPQLevel {
			t.Fatalf("decoded level %d above maximum", pin.Level)
		}
		if pin.Level == 0 && !pin.Binding {
			t.Fatalf("decoded a record with neither level nor binding evidence")
		}
		if pin.LastRefreshed > now {
			t.Fatalf("decoded future last_refreshed %d at now %d", pin.LastRefreshed, now)
		}
	}
}

func FuzzDecodePinSnapshot(f *testing.F) {
	addPinSnapshotFuzzSeeds(f)
	dir := f.TempDir()
	path := filepath.Join(dir, "snapshot.bin")
	f.Fuzz(func(t *testing.T, input []byte) {
		snapshot, now, capacity, useFile := pinSnapshotFuzzInput(input)
		pins, clamped, err := decodePinSnapshot("fuzz", snapshot, now, capacity)
		if err != nil {
			return
		}
		checkDecodedPinSnapshot(t, pins, clamped, now, capacity)

		encoded, err := marshalPinSnapshot("fuzz", pins)
		if err != nil {
			t.Fatalf("decoded snapshot does not encode: %v", err)
		}
		if clamped == 0 && !bytes.Equal(encoded, snapshot) {
			t.Fatalf("unclamped snapshot round trip changed bytes: input %x, encoded %x", snapshot, encoded)
		}
		reparsed, reparsedClamped, err := decodePinSnapshot("fuzz", encoded, now, capacity)
		if err != nil {
			t.Fatalf("encoded snapshot does not decode: %v", err)
		}
		if reparsedClamped != 0 {
			t.Fatalf("encoded snapshot clamps %d records", reparsedClamped)
		}
		if !reflect.DeepEqual(reparsed, pins) {
			t.Fatalf("snapshot round trip changed records: got %#v, want %#v", reparsed, pins)
		}

		if !useFile {
			return
		}
		if err := os.WriteFile(path, snapshot, 0o600); err != nil {
			t.Fatalf("write snapshot input: %v", err)
		}
		policy := DefaultPinPolicy()
		policy.Capacity = capacity
		report, err := LoadPinStoreWithReport(path, policy, now)
		if err != nil {
			t.Fatalf("file reader rejected a snapshot the byte decoder accepted: %v", err)
		}
		if report.ClampedRecords != clamped {
			t.Fatalf("file reader clamped %d records, byte decoder clamped %d", report.ClampedRecords, clamped)
		}
		if !reflect.DeepEqual(report.Store.Pins(), pins) {
			t.Fatalf("file reader records differ: got %#v, want %#v", report.Store.Pins(), pins)
		}
	})
}
