package picr

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

type pinSnapshotVectorRecord struct {
	Peer          string  `json:"peer"`
	Level         uint8   `json:"level"`
	Binding       bool    `json:"binding"`
	LastRefreshed string  `json:"last_refreshed"`
	LastSuite     *string `json:"last_suite"`
}

type pinSnapshotVectorCase struct {
	Name           string                    `json:"name"`
	Hex            string                    `json:"hex"`
	Now            string                    `json:"now"`
	Capacity       int                       `json:"capacity"`
	Records        []pinSnapshotVectorRecord `json:"records"`
	Error          string                    `json:"error"`
	ClampedRecords int                       `json:"clamped_records"`
}

type pinSnapshotVectors struct {
	Positive []pinSnapshotVectorCase `json:"positive"`
	Negative []pinSnapshotVectorCase `json:"negative"`
	Clamp    pinSnapshotVectorCase   `json:"clamp"`
}

func parseVectorTime(t *testing.T, value string) Time {
	t.Helper()
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		t.Fatalf("bad vector time %q: %v", value, err)
	}
	return Time(parsed)
}

func vectorPin(t *testing.T, record pinSnapshotVectorRecord) Pin {
	t.Helper()
	pin := Pin{
		Level:         record.Level,
		Binding:       record.Binding,
		LastRefreshed: parseVectorTime(t, record.LastRefreshed),
	}
	if record.LastSuite != nil {
		suite := parseSuiteID(t, *record.LastSuite)
		pin.LastSuite = &suite
	}
	return pin
}

func requireVectorPins(t *testing.T, store *PinStore[string], records []pinSnapshotVectorRecord) {
	t.Helper()
	want := make(map[string]Pin, len(records))
	for _, record := range records {
		want[record.Peer] = vectorPin(t, record)
	}
	requireSameSnapshotPins(t, store.Pins(), want)
}

func pinSnapshotErrorKind(err error) string {
	var corrupt *PinSnapshotCorruptError
	if errors.As(err, &corrupt) {
		return corrupt.Reason
	}
	var unsupported *PinSnapshotUnsupportedVersionError
	if errors.As(err, &unsupported) {
		return "unsupported_version"
	}
	return ""
}

func writeVectorSnapshot(t *testing.T, caseHex string) string {
	t.Helper()
	bytes, err := hex.DecodeString(caseHex)
	if err != nil {
		t.Fatalf("bad vector hex: %v", err)
	}
	path := filepath.Join(t.TempDir(), "pins.bin")
	if err := os.WriteFile(path, bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPinSnapshotPositiveVectorsRoundTripExactly(t *testing.T) {
	var vectors pinSnapshotVectors
	loadVectorJSON(t, "pin_snapshot.json", &vectors)
	for _, testCase := range vectors.Positive {
		t.Run(testCase.Name, func(t *testing.T) {
			now := parseVectorTime(t, testCase.Now)
			store, err := NewPinStore[string](snapshotTestPolicy(testCase.Capacity))
			if err != nil {
				t.Fatal(err)
			}
			for _, record := range testCase.Records {
				if !store.Restore(record.Peer, vectorPin(t, record), now) {
					t.Fatalf("expected vector record for %q was rejected", record.Peer)
				}
			}
			path := filepath.Join(t.TempDir(), "pins.bin")
			if err := SavePinStore(path, store); err != nil {
				t.Fatal(err)
			}
			written, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(written); got != testCase.Hex {
				t.Fatalf("encoder hex = %s, want %s", got, testCase.Hex)
			}

			report, err := LoadPinStoreWithReport(path, snapshotTestPolicy(testCase.Capacity), now)
			if err != nil {
				t.Fatal(err)
			}
			if report.ClampedRecords != 0 {
				t.Fatalf("clamped records = %d, want 0", report.ClampedRecords)
			}
			requireVectorPins(t, report.Store, testCase.Records)
		})
	}
}

func TestPinSnapshotNegativeVectorsHaveCanonicalErrorKinds(t *testing.T) {
	var vectors pinSnapshotVectors
	loadVectorJSON(t, "pin_snapshot.json", &vectors)
	for _, testCase := range vectors.Negative {
		t.Run(testCase.Name, func(t *testing.T) {
			path := writeVectorSnapshot(t, testCase.Hex)
			capacity := testCase.Capacity
			if capacity == 0 {
				capacity = 100000
			}
			_, err := LoadPinStore(path, snapshotTestPolicy(capacity), 200)
			if err == nil {
				t.Fatal("negative vector unexpectedly loaded")
			}
			if got := pinSnapshotErrorKind(err); got != testCase.Error {
				t.Fatalf("error kind = %q, want %q (error: %v)", got, testCase.Error, err)
			}
		})
	}
}

func TestPinSnapshotClampVectorClampsAndReportsFutureTimestamps(t *testing.T) {
	var vectors pinSnapshotVectors
	loadVectorJSON(t, "pin_snapshot.json", &vectors)
	testCase := vectors.Clamp
	path := writeVectorSnapshot(t, testCase.Hex)
	report, err := LoadPinStoreWithReport(path, snapshotTestPolicy(testCase.Capacity), parseVectorTime(t, testCase.Now))
	if err != nil {
		t.Fatal(err)
	}
	if report.ClampedRecords != testCase.ClampedRecords {
		t.Fatalf("clamped records = %d, want %d", report.ClampedRecords, testCase.ClampedRecords)
	}
	requireVectorPins(t, report.Store, testCase.Records)
}
