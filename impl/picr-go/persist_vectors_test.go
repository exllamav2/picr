package picr

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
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
	Name          string                    `json:"name"`
	Hex           string                    `json:"hex"`
	Now           string                    `json:"now"`
	Capacity      int                       `json:"capacity"`
	Records       []pinSnapshotVectorRecord `json:"records"`
	Error         string                    `json:"error"`
	FutureRecords int                       `json:"future_records"`
}

type pinSnapshotVectors struct {
	MaxFileBytes int64                   `json:"max_file_bytes"`
	MaxKeyBytes  uint64                  `json:"max_key_bytes"`
	Positive     []pinSnapshotVectorCase `json:"positive"`
	Negative     []pinSnapshotVectorCase `json:"negative"`
	Future       pinSnapshotVectorCase   `json:"future"`
	Futures      []pinSnapshotVectorCase `json:"futures"`
}

func snapshotVectors(t *testing.T) pinSnapshotVectors {
	t.Helper()
	var vectors pinSnapshotVectors
	loadVectorJSON(t, "pin_snapshot.json", &vectors)
	vectors.Futures = []pinSnapshotVectorCase{vectors.Future}
	if path := os.Getenv("PICR_SNAPSHOT_CASES"); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var extra pinSnapshotVectors
		if err := json.Unmarshal(data, &extra); err != nil {
			t.Fatal(err)
		}
		if len(extra.Positive) == 0 || len(extra.Negative) == 0 || len(extra.Futures) == 0 {
			t.Fatal("empty generated snapshot group")
		}
		vectors.Positive = append(vectors.Positive, extra.Positive...)
		vectors.Negative = append(vectors.Negative, extra.Negative...)
		vectors.Futures = append(vectors.Futures, extra.Futures...)
	}
	return vectors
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

func TestPinSnapshotLimits(t *testing.T) {
	vectors := snapshotVectors(t)
	if MaxPinSnapshotBytes != vectors.MaxFileBytes || MaxPinSnapshotKeyBytes != vectors.MaxKeyBytes {
		t.Fatalf("limits are %d and %d, want %d and %d", MaxPinSnapshotBytes, MaxPinSnapshotKeyBytes, vectors.MaxFileBytes, vectors.MaxKeyBytes)
	}
}

func TestPinSnapshotPositiveVectorsRoundTripExactly(t *testing.T) {
	vectors := snapshotVectors(t)
	for _, testCase := range vectors.Positive {
		t.Run(testCase.Name, func(t *testing.T) {
			now := parseVectorTime(t, testCase.Now)
			store, err := NewPinStore[string](snapshotTestPolicy(testCase.Capacity))
			if err != nil {
				t.Fatal(err)
			}
			records := slices.Clone(testCase.Records)
			slices.Reverse(records)
			for _, record := range records {
				if !store.Restore(record.Peer, vectorPin(t, record)) {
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
			if report.FutureRecords != 0 {
				t.Fatalf("future records = %d, want 0", report.FutureRecords)
			}
			requireVectorPins(t, report.Store, testCase.Records)
		})
	}
}

func TestPinSnapshotNegativeVectorsHaveCanonicalErrorKinds(t *testing.T) {
	vectors := snapshotVectors(t)
	for _, testCase := range vectors.Negative {
		t.Run(testCase.Name, func(t *testing.T) {
			path := writeVectorSnapshot(t, testCase.Hex)
			capacity := testCase.Capacity
			if capacity == 0 {
				capacity = 100000
			}
			_, err := LoadPinStore(path, snapshotTestPolicy(capacity))
			if err == nil {
				t.Fatal("negative vector unexpectedly loaded")
			}
			if got := pinSnapshotErrorKind(err); got != testCase.Error {
				t.Fatalf("error kind = %q, want %q (error: %v)", got, testCase.Error, err)
			}
		})
	}
}

func TestPinSnapshotFutureVectorKeepsAndCountsFutureTimestamps(t *testing.T) {
	for _, testCase := range snapshotVectors(t).Futures {
		t.Run(testCase.Name, func(t *testing.T) {
			path := writeVectorSnapshot(t, testCase.Hex)
			report, err := LoadPinStoreWithReport(path, snapshotTestPolicy(testCase.Capacity), parseVectorTime(t, testCase.Now))
			if err != nil {
				t.Fatal(err)
			}
			if report.FutureRecords != testCase.FutureRecords {
				t.Fatalf("future records = %d, want %d", report.FutureRecords, testCase.FutureRecords)
			}
			requireVectorPins(t, report.Store, testCase.Records)

			// A host that loads and saves while its clock is behind changes
			// nothing.
			if err := SavePinStore(path, report.Store); err != nil {
				t.Fatal(err)
			}
			saved, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(saved); got != testCase.Hex {
				t.Fatalf("save after load = %s, want %s", got, testCase.Hex)
			}
		})
	}
}
