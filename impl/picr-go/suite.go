package picr

import "slices"

// SuiteID is an opaque suite identifier. It is an alias for uint16,
// matching the Rust type alias. Per threat T5 a suite id commits to its
// parameter sizes, so two strengths never share an id.
type SuiteID = uint16

// MaxPQLevel is the highest meaningful PQ level, NIST security
// categories 1 to 5.
const MaxPQLevel uint8 = 5

// SuiteInfo describes the security attributes of a suite.
type SuiteInfo struct {
	// PQLevel is the NIST security category of the post-quantum key
	// exchange component, 1 to 5, or 0 if the suite has none. Floors and
	// pins are expressed in this unit.
	PQLevel uint8
	// Hybrid records whether the suite also has a classical key exchange
	// component. It is audit information; floors do not depend on it.
	Hybrid bool
}

// ClassicalSuiteInfo returns the attributes of a classical-only suite.
func ClassicalSuiteInfo() SuiteInfo {
	return SuiteInfo{PQLevel: 0, Hybrid: false}
}

// HybridSuiteInfo returns the attributes of a hybrid suite whose
// post-quantum component has the given NIST security category.
func HybridSuiteInfo(pqLevel uint8) SuiteInfo {
	return SuiteInfo{PQLevel: pqLevel, Hybrid: true}
}

// PQOnlySuiteInfo returns the attributes of a post-quantum-only suite.
func PQOnlySuiteInfo(pqLevel uint8) SuiteInfo {
	return SuiteInfo{PQLevel: pqLevel, Hybrid: false}
}

// SuiteEntry is one row in a suite registry.
type SuiteEntry struct {
	ID   SuiteID
	Info SuiteInfo
}

// SuiteRegistry is the shared codepoint table. Every deployment that
// talks to another must agree on it; it is append-only and an id is
// never reassigned.
type SuiteRegistry struct {
	suites []SuiteEntry
}

// NewSuiteRegistry constructs a registry. It rejects a duplicate id or a
// PQ level above MaxPQLevel, since either makes the table meaningless.
func NewSuiteRegistry(suites []SuiteEntry) (*SuiteRegistry, error) {
	entries := make([]SuiteEntry, len(suites))
	copy(entries, suites)
	for i, entry := range entries {
		for _, prior := range entries[:i] {
			if prior.ID == entry.ID {
				return nil, &RegistryDuplicateSuiteError{Suite: entry.ID}
			}
		}
		if entry.Info.PQLevel > MaxPQLevel {
			return nil, &RegistryLevelAboveMaxError{Suite: entry.ID, Level: entry.Info.PQLevel}
		}
	}
	return &SuiteRegistry{suites: entries}, nil
}

// Get returns the attributes of a suite, or false if this registry does
// not know it.
func (r *SuiteRegistry) Get(s SuiteID) (SuiteInfo, bool) {
	if r == nil {
		return SuiteInfo{}, false
	}
	for _, entry := range r.suites {
		if entry.ID == s {
			return entry.Info, true
		}
	}
	return SuiteInfo{}, false
}

// PQLevel returns the suite's PQ level. The boolean is false if this
// registry does not know the suite. Unknown is never treated as strong.
func (r *SuiteRegistry) PQLevel(s SuiteID) (uint8, bool) {
	info, ok := r.Get(s)
	return info.PQLevel, ok
}

// CheckOwnOffer checks an offer this host is about to send. A host must
// not offer a suite its own registry does not know; that rule is what
// makes both peers compute the same expected suite. On failure the error
// is an *UnknownSuiteError carrying the first unknown suite.
func (r *SuiteRegistry) CheckOwnOffer(suites []SuiteID) error {
	for _, suite := range suites {
		if _, ok := r.Get(suite); !ok {
			return &UnknownSuiteError{Suite: suite}
		}
	}
	return nil
}

// Without returns this table without the given suites, for a host that
// withdraws them. Take them out of the offer as well: CheckOwnOffer
// rejects them from then on. A suite that this registry does not have is
// an *UnknownSuiteError, because a wrong id would leave the suite in use.
func (r *SuiteRegistry) Without(suites []SuiteID) (*SuiteRegistry, error) {
	if err := r.CheckOwnOffer(suites); err != nil {
		return nil, err
	}
	rest := &SuiteRegistry{}
	if r != nil {
		for _, entry := range r.suites {
			if !slices.Contains(suites, entry.ID) {
				rest.suites = append(rest.suites, entry)
			}
		}
	}
	return rest, nil
}

// Codepoints from the IANA TLS Supported Groups registry. PICR v0.2
// reuses that registry instead of inventing one.
const (
	GroupSECP256R1          SuiteID = 0x0017
	GroupSECP384R1          SuiteID = 0x0018
	GroupSECP521R1          SuiteID = 0x0019
	GroupX25519             SuiteID = 0x001d
	GroupX448               SuiteID = 0x001e
	GroupMLKEM512           SuiteID = 0x0200
	GroupMLKEM768           SuiteID = 0x0201
	GroupMLKEM1024          SuiteID = 0x0202
	GroupSECP256R1MLKEM768  SuiteID = 0x11eb
	GroupX25519MLKEM768     SuiteID = 0x11ec
	GroupSECP384R1MLKEM1024 SuiteID = 0x11ed
	GroupSECP256R1MLKEM512  SuiteID = 0x11e9
	GroupMLKEM512X25519     SuiteID = 0x11ea
	GroupCurveSM2MLKEM768   SuiteID = 0x11ee
	GroupMLKEM1024X448      SuiteID = 0x11ef
	GroupPrivateUseStart    SuiteID = 0xfe00
	GroupPrivateUseEnd      SuiteID = 0xfeff
)

// StandardRegistryVersion is the version of StandardRegistry. It is
// bumped whenever an entry is added. Entries are never changed or
// removed. A host withdraws a suite in its own configuration (Without),
// not here (spec v0.2 section 11 Q4).
const StandardRegistryVersion uint16 = 2

// StandardRegistry returns the standard table: every assigned TLS group
// PICR knows, with the NIST category of its ML-KEM component (512 is 1,
// 768 is 3, 1024 is 5). The table is valid by construction.
func StandardRegistry() *SuiteRegistry {
	return &SuiteRegistry{suites: []SuiteEntry{
		{ID: GroupSECP256R1, Info: ClassicalSuiteInfo()},
		{ID: GroupSECP384R1, Info: ClassicalSuiteInfo()},
		{ID: GroupSECP521R1, Info: ClassicalSuiteInfo()},
		{ID: GroupX25519, Info: ClassicalSuiteInfo()},
		{ID: GroupX448, Info: ClassicalSuiteInfo()},
		{ID: GroupMLKEM512, Info: PQOnlySuiteInfo(1)},
		{ID: GroupMLKEM768, Info: PQOnlySuiteInfo(3)},
		{ID: GroupMLKEM1024, Info: PQOnlySuiteInfo(5)},
		{ID: GroupSECP256R1MLKEM768, Info: HybridSuiteInfo(3)},
		{ID: GroupX25519MLKEM768, Info: HybridSuiteInfo(3)},
		{ID: GroupSECP384R1MLKEM1024, Info: HybridSuiteInfo(5)},
		{ID: GroupSECP256R1MLKEM512, Info: HybridSuiteInfo(1)},
		{ID: GroupMLKEM512X25519, Info: HybridSuiteInfo(1)},
		{ID: GroupCurveSM2MLKEM768, Info: HybridSuiteInfo(3)},
		{ID: GroupMLKEM1024X448, Info: HybridSuiteInfo(5)},
	}}
}

// StandardRegistryWith returns the standard table plus extra entries:
// private use codepoints for experiments, or assigned groups the
// standard table does not list yet. An extra entry may not redefine a
// standard one.
func StandardRegistryWith(extra []SuiteEntry) (*SuiteRegistry, error) {
	standard := StandardRegistry()
	all := make([]SuiteEntry, 0, len(standard.suites)+len(extra))
	all = append(all, standard.suites...)
	all = append(all, extra...)
	return NewSuiteRegistry(all)
}
