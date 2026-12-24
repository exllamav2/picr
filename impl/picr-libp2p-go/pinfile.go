package picrlibp2p

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/peer"
)

// The rules for pin files are in docs/design/pin-files.md. They are the same
// in all four languages.

// slowSaveShare keeps saving at about 1 % of the time: the next save waits this
// many times as long as the last one took.
const slowSaveShare = 100

// pinFileDelays says how long a change waits for its save.
type pinFileDelays struct {
	// save is for a change of what a pin protects. It collects the changes that
	// follow the first one.
	save time.Duration
	// refresh is for pins that only got newer.
	refresh time.Duration
	// retry is for the save after a failed one.
	retry time.Duration
	// slow bounds the pause after a slow save.
	slow time.Duration
}

var defaultPinFileDelays = pinFileDelays{
	save:    time.Second,
	refresh: time.Hour,
	retry:   10 * time.Second,
	slow:    time.Minute,
}

// pinFile keeps the learned pins of one guard in a file.
type pinFile struct {
	guard *Guard
	path  string

	// saving is held for a whole save, so only one runs at a time. It is always
	// taken before guard.mu.
	saving sync.Mutex
	// stamp is the content that this guard last read or wrote. It belongs to
	// saving.
	stamp picr.PinSnapshotStamp

	// The fields below belong to guard.mu.

	delays pinFileDelays
	// timer starts the next save at due. It is nil when none is planned.
	timer *time.Timer
	due   time.Time
	// changes counts all changes of the pins, saved those that are in the file.
	changes, saved uint64
	// urgent means that an unsaved change must not wait for delays.refresh.
	urgent bool
	// running means that a save is writing. It plans the next one when it ends.
	running bool
	// stopped ends the automatic saves. Close sets it.
	stopped bool

	took        time.Duration
	lastSaved   time.Time
	failedSaves uint64
	lastError   error
}

// CreatePinFile creates an empty pin file for OpenGuard. Call it once, in the
// step that creates the identity key of the node, and not at every start: a
// node whose file got lost must not go on as if it had never met a peer.
//
// It fails when path exists, also as a link that leads nowhere, and never
// replaces anything.
func CreatePinFile(path string) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		// The path is ours now. SavePins replaces the file as a whole and syncs
		// the directory.
		if err = file.Close(); err == nil {
			_, err = picr.SavePins(path, nil, picr.PinSnapshotStamp{})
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

// OpenGuard is NewGuard with the learned pins of the file at path. The guard
// saves every later change to that file by itself: a new or stronger pin and a
// reset within about a second, a pin that only got newer within an hour. Call
// Close when the node stops.
//
// Open the guard before the host listens or dials. Do not go on with an empty
// guard when OpenGuard fails: every peer would then be a first contact. The
// error matches fs.ErrNotExist when the file is missing.
//
// Only one guard may use a file at a time. A guard does not overwrite a file
// that something else has changed, see Flush.
func OpenGuard(path string, policy picr.PinPolicy, options ...GuardOption) (*Guard, error) {
	guard, err := NewGuard(policy, options...)
	if err != nil {
		return nil, err
	}
	file, err := loadPinFile(path, guard)
	if errors.Is(err, fs.ErrNotExist) {
		err = fmt.Errorf("%w. Create it once with CreatePinFile, or restore a backup if this node had one", err)
	}
	if err != nil {
		return nil, fmt.Errorf("picr cannot open the pin file: %w", err)
	}
	guard.file = file
	return guard, nil
}

func loadPinFile(path string, guard *Guard) (*pinFile, error) {
	// A save replaces the path itself. Follow links now, so that it replaces the
	// file and not the link, and make the path independent of the working
	// directory.
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	if path, err = filepath.Abs(path); err != nil {
		return nil, err
	}
	pins, stamp, err := picr.LoadPins(path, guard.store.Policy().Capacity)
	if err != nil {
		return nil, err
	}
	now, future := guard.now(), 0
	for text, pin := range pins {
		peerID, ok := peerOfRecord(text)
		if !ok {
			return nil, fmt.Errorf("%s: %q is not a peer ID in base58", path, text)
		}
		if !guard.store.Restore(peerID, pin) {
			return nil, fmt.Errorf("%s: the pin of %s is not possible", path, text)
		}
		if pin.LastRefreshed > now {
			future++
		}
	}
	if future > 0 {
		guard.log().Warn("picr: stored pins are ahead of the clock", "path", path, "pins", future)
	}
	return &pinFile{guard: guard, path: path, stamp: stamp, delays: defaultPinFileDelays}, nil
}

// peerOfRecord returns the peer that a record of a pin file belongs to. The key
// is the peer ID in base58 and nothing else.
func peerOfRecord(key string) (peer.ID, bool) {
	peerID, err := peer.Decode(key)
	return peerID, err == nil && peerID.String() == key
}

// Flush saves all changes now and returns the error if that fails. Without a
// pin file it does nothing.
//
// The error matches picr.ErrPinSnapshotChanged when something else has changed
// the file. The guard then leaves the file alone and ends its automatic saves,
// because one of the two states would be lost. All later calls return the same
// error. Restart the node to go on with the changed file.
func (g *Guard) Flush() error {
	if g.file == nil {
		return nil
	}
	return g.file.save(false)
}

// Close saves all changes and ends the automatic saves. The guard still judges
// sessions after that, but keeps what it learns in memory. Without a pin file
// Close does nothing.
func (g *Guard) Close() error {
	if g.file == nil {
		return nil
	}
	g.mu.Lock()
	g.file.stopped = true
	g.mu.Unlock()
	return g.file.save(false)
}

// PinFileStatus describes the pins of a guard and the state of its file.
type PinFileStatus struct {
	// Path is the real path of the file. It is empty without a pin file.
	Path string
	// Pins is the number of pins in memory. New peers get no pin when it has
	// reached Capacity; GuardStats.StoreFull counts their sessions.
	Pins, Capacity int
	// Expired is the number of pins that are too old to protect. Future is the
	// number of pins with a refresh time ahead of the clock, which means that
	// this clock is or was wrong.
	Expired, Future int
	// Unsaved reports whether the file lacks a change.
	Unsaved bool
	// LastSaved is the time of the last save by this guard, or zero.
	LastSaved time.Time
	// FailedSaves counts all failed saves. LastError is nil again after a save
	// that worked.
	FailedSaves uint64
	LastError   error
}

// PinFileStatus returns the current state. It also works without a pin file. It
// looks at every pin, so do not call it for every session.
func (g *Guard) PinFileStatus() PinFileStatus {
	g.mu.Lock()
	now, policy, pins := g.now(), g.store.Policy(), g.store.Pins()
	status := PinFileStatus{Pins: len(pins), Capacity: policy.Capacity}
	if f := g.file; f != nil {
		status.Path = f.path
		status.Unsaved = f.changes != f.saved
		status.LastSaved = f.lastSaved
		status.FailedSaves = f.failedSaves
		status.LastError = f.lastError
	}
	g.mu.Unlock()
	for _, pin := range pins {
		if pin.LastRefreshed > now {
			status.Future++
		} else if now-pin.LastRefreshed >= policy.MaxAge {
			status.Expired++
		}
	}
	return status
}

// pinsChangedLocked notes a change of the pins that is not in the file yet.
func (g *Guard) pinsChangedLocked(urgent bool) {
	f := g.file
	if f == nil {
		return
	}
	f.changes++
	f.urgent = f.urgent || urgent
	f.planLocked()
}

// noteOutcomeLocked finds out whether a session changed the pins. before is the
// pin of the peer ahead of the session.
func (g *Guard) noteOutcomeLocked(peerID peer.ID, before picr.Pin, outcome picr.Outcome[peer.ID], now picr.Time) {
	if g.file == nil || outcome.Verdict == picr.VerdictRefuse {
		return // a refused session changes nothing
	}
	for _, event := range outcome.Events {
		switch event.Kind.(type) {
		case picr.Raised, picr.BindingPinned, picr.Expired:
			g.pinsChangedLocked(true)
			return
		}
	}
	after, _ := g.store.Pin(peerID, now)
	if after.LastRefreshed != before.LastRefreshed || !sameSuite(after.LastSuite, before.LastSuite) {
		g.pinsChangedLocked(false)
	}
}

func sameSuite(a, b *picr.SuiteID) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// planLocked starts the timer of the next save when there is something to save.
// It never moves a planned save back, so a busy node cannot postpone it.
func (f *pinFile) planLocked() {
	if f.changes == f.saved || f.running || f.stopped {
		return
	}
	delay := f.delays.refresh
	if f.urgent {
		delay = f.delays.save
		if f.lastError != nil {
			delay = f.delays.retry
		}
		delay = max(delay, min(slowSaveShare*f.took, f.delays.slow))
	}
	due := time.Now().Add(delay)
	if f.timer != nil {
		if !due.Before(f.due) {
			return
		}
		f.timer.Stop()
	}
	f.due = due
	f.timer = time.AfterFunc(delay, func() { _ = f.save(true) })
}

// save writes the pins if there are unsaved changes. It logs the first failure
// of a series and the end of the series, after it has released all locks. A
// changed file ends the automatic saves, so it always gets a line.
func (f *pinFile) save(automatic bool) error {
	before, err := f.saveChanges(automatic)
	if err != nil && (before == nil || changedFile(err) && !changedFile(before)) {
		f.guard.log().Error("picr: saving the pins failed", "path", f.path, "error", err)
	}
	if err == nil && before != nil {
		f.guard.log().Warn("picr: saving the pins works again", "path", f.path)
	}
	return err
}

func changedFile(err error) bool {
	return errors.Is(err, picr.ErrPinSnapshotChanged)
}

func (f *pinFile) saveChanges(automatic bool) (before, err error) {
	f.saving.Lock()
	defer f.saving.Unlock()

	g, start := f.guard, time.Now()
	g.mu.Lock()
	if f.timer != nil {
		f.timer.Stop()
		f.timer = nil
	}
	if f.changes == f.saved || (automatic && f.stopped) {
		g.mu.Unlock()
		return nil, nil
	}
	if err := f.lastError; changedFile(err) {
		// This lasts until a restart, even if a save could work again because
		// the old content is back.
		g.mu.Unlock()
		return err, err
	}
	pins, changes := g.store.Pins(), f.changes
	f.running, f.urgent = true, false
	g.mu.Unlock()

	// Handshakes go on while this writes.
	records := make(map[string]picr.Pin, len(pins))
	for peerID, pin := range pins {
		records[peerID.String()] = pin
	}
	f.stamp, err = picr.SavePins(f.path, records, f.stamp)

	g.mu.Lock()
	defer g.mu.Unlock()
	before = f.lastError
	f.running, f.took, f.lastError = false, time.Since(start), err
	if err == nil {
		f.saved, f.lastSaved = changes, time.Now()
	} else {
		f.failedSaves++
		f.urgent = true
	}
	f.planLocked()
	return before, err
}
