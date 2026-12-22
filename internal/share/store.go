package share

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Backend is the storage interface used by the share HTTP routes.
type Backend interface {
	PutBlob(id string, body []byte) error
	GetBlob(id string) (io.ReadCloser, error)
	DeleteBlob(id string) error
	Op(id string, op Op, req OpRequest) (OpReply, error)
}

// StoreUsage exposes current relay-wide share totals.
type StoreUsage struct {
	Bytes  int64
	Shares int
}

// FileStoreOptions configures OpenFileStore.
type FileStoreOptions struct {
	Dir           string
	Nudge         func(serverID, shareID string)
	SweepInterval time.Duration
	Limits        StoreLimits
	Now           func() time.Time
	// WriteFile overrides synced temp-file writes (used in tests to simulate ENOSPC).
	WriteFile func(path string, data []byte) error
}

// FileStore implements Backend using atomic files on disk (<id>.json + <id>.blob).
type FileStore struct {
	dir       string
	nudge     func(serverID, shareID string)
	limits    StoreLimits
	now       func() time.Time
	writeFile func(path string, data []byte) error

	lockMu sync.Mutex
	locks  map[string]*refLock

	usageMu      sync.Mutex
	blobSizes    map[string]int64
	totalBytes   int64
	lastWarnTime time.Time

	sweepMu     sync.Mutex
	stopCh      chan struct{}
	stopOnce    sync.Once
	sweepDoneCh chan struct{}
}

type refLock struct {
	mu   sync.Mutex
	refs int
}

var shareFilePattern = regexp.MustCompile(`^([A-Za-z0-9_-]{22})\.(json|blob)$`)

func isDiskFull(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

func defaultWriteFileSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// OpenFileStore creates the share directory, scans existing blobs against relay-wide
// limits, starts the periodic sweep, and returns a FileStore.
func OpenFileStore(opts FileStoreOptions) (*FileStore, error) {
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return nil, err
	}
	limits := DefaultStoreLimits()
	if opts.Limits.MaxBytes > 0 {
		limits.MaxBytes = opts.Limits.MaxBytes
	}
	if opts.Limits.MaxShares > 0 {
		limits.MaxShares = opts.Limits.MaxShares
	}
	if opts.SweepInterval <= 0 {
		opts.SweepInterval = DefaultSweepInterval
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	writeFn := opts.WriteFile
	if writeFn == nil {
		writeFn = defaultWriteFileSynced
	}

	s := &FileStore{
		dir:         opts.Dir,
		nudge:       opts.Nudge,
		limits:      limits,
		now:         opts.Now,
		writeFile:   writeFn,
		locks:       make(map[string]*refLock),
		blobSizes:   make(map[string]int64),
		stopCh:      make(chan struct{}),
		sweepDoneCh: make(chan struct{}),
	}

	// Count existing share blobs on disk against relay-wide limits from startup.
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		match := shareFilePattern.FindStringSubmatch(e.Name())
		if match == nil || match[2] != "blob" {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		s.blobSizes[match[1]] = info.Size()
		s.totalBytes += info.Size()
	}

	go func() {
		defer close(s.sweepDoneCh)
		s.Sweep()
		ticker := time.NewTicker(opts.SweepInterval)
		defer ticker.Stop()
		for {
			select {
			case <-s.stopCh:
				return
			case <-ticker.C:
				s.Sweep()
			}
		}
	}()

	return s, nil
}

// Usage returns the current relay-wide share storage totals.
func (s *FileStore) Usage() StoreUsage {
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	return StoreUsage{
		Bytes:  s.totalBytes,
		Shares: len(s.blobSizes),
	}
}

// Close stops the periodic sweep goroutine.
func (s *FileStore) Close() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
	<-s.sweepDoneCh
}

func (s *FileStore) withShareLock(id string, fn func() error) error {
	s.lockMu.Lock()
	rl := s.locks[id]
	if rl == nil {
		rl = &refLock{}
		s.locks[id] = rl
	}
	rl.refs++
	s.lockMu.Unlock()

	rl.mu.Lock()
	err := fn()
	rl.mu.Unlock()

	s.lockMu.Lock()
	rl.refs--
	if rl.refs == 0 {
		delete(s.locks, id)
	}
	s.lockMu.Unlock()
	return err
}

func assertShareID(id string) error {
	if !ShareIDPattern.MatchString(id) {
		return errors.New("invalid share id")
	}
	return nil
}

func (s *FileStore) recordPath(id string) string {
	return filepath.Join(s.dir, id+".json")
}

func (s *FileStore) blobPath(id string) string {
	return filepath.Join(s.dir, id+".blob")
}

func syncDir(dir string) {
	f, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = f.Sync()
	_ = f.Close()
}

func (s *FileStore) writeAtomic(target string, data []byte) error {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	temp := filepath.Join(s.dir, "."+hex.EncodeToString(rnd[:])+".tmp")

	if err := s.writeFile(temp, data); err != nil {
		_ = os.Remove(temp)
		return err
	}
	if err := os.Rename(temp, target); err != nil {
		_ = os.Remove(temp)
		return err
	}
	syncDir(s.dir)
	return nil
}

func (s *FileStore) readRecord(id string) (*Record, error) {
	raw, err := os.ReadFile(s.recordPath(id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var rec Record
	if err := json.Unmarshal(raw, &rec); err != nil {
		log.Printf("[relay] share record unreadable shareId=%s", id)
		return nil, nil
	}
	if rec.Opens == nil {
		rec.Opens = []int64{}
	}
	return &rec, nil
}

func (s *FileStore) releaseBlobUsage(id string) {
	s.usageMu.Lock()
	if prev, ok := s.blobSizes[id]; ok {
		s.totalBytes -= prev
		delete(s.blobSizes, id)
	}
	s.usageMu.Unlock()
}

func (s *FileStore) deleteBlob(id string) error {
	err := os.Remove(s.blobPath(id))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.releaseBlobUsage(id)
	return nil
}

func (s *FileStore) deleteBlobLater(id string) {
	if err := s.deleteBlob(id); err != nil {
		log.Printf("[relay] share blob delete failed shareId=%s, retrying on the next sweep: %v", id, err)
	}
}

func (s *FileStore) settle(record *Record, now int64) (*Record, error) {
	step := ComputeWakeStep(record, now)
	switch step.Action {
	case WakePurge:
		s.deleteBlobLater(record.ID)
		if err := os.Remove(s.recordPath(record.ID)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		return nil, nil
	case WakeExpire:
		s.deleteBlobLater(record.ID)
		return record, nil
	default:
		return record, nil
	}
}

// PutBlob writes the share ciphertext atomically while enforcing relay-wide quotas.
func (s *FileStore) PutBlob(id string, body []byte) error {
	if err := assertShareID(id); err != nil {
		return err
	}
	size := int64(len(body))

	s.usageMu.Lock()
	prev, existed := s.blobSizes[id]
	projectedBytes := s.totalBytes - prev + size
	projectedShares := len(s.blobSizes)
	if !existed {
		projectedShares++
	}
	if projectedBytes > s.limits.MaxBytes || projectedShares > s.limits.MaxShares {
		s.usageMu.Unlock()
		log.Printf("[relay] share storage quota exceeded bytes=%d/%d shares=%d/%d", projectedBytes, s.limits.MaxBytes, projectedShares, s.limits.MaxShares)
		return ErrShareCapacity
	}
	s.blobSizes[id] = size
	s.totalBytes = projectedBytes
	now := s.now()
	highWater := (s.limits.MaxBytes > 0 && projectedBytes*100 >= s.limits.MaxBytes*80) ||
		(s.limits.MaxShares > 0 && projectedShares*100 >= s.limits.MaxShares*80)
	shouldWarn := highWater && (s.lastWarnTime.IsZero() || now.Sub(s.lastWarnTime) >= 5*time.Minute)
	if shouldWarn {
		s.lastWarnTime = now
	}
	s.usageMu.Unlock()

	if shouldWarn {
		log.Printf("[relay] share storage high watermark bytes=%d/%d shares=%d/%d", projectedBytes, s.limits.MaxBytes, projectedShares, s.limits.MaxShares)
	}

	if err := s.writeAtomic(s.blobPath(id), body); err != nil {
		s.usageMu.Lock()
		if existed {
			s.totalBytes = s.totalBytes - s.blobSizes[id] + prev
			s.blobSizes[id] = prev
		} else {
			s.totalBytes -= s.blobSizes[id]
			delete(s.blobSizes, id)
		}
		s.usageMu.Unlock()
		if isDiskFull(err) {
			log.Printf("[relay] share storage disk full: %v", err)
			return ErrShareCapacity
		}
		return err
	}
	return nil
}

// GetBlob opens the share ciphertext for streaming; returns (nil, nil) if missing.
func (s *FileStore) GetBlob(id string) (io.ReadCloser, error) {
	if err := assertShareID(id); err != nil {
		return nil, err
	}
	f, err := os.Open(s.blobPath(id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return f, nil
}

// DeleteBlob removes a share ciphertext file if present.
func (s *FileStore) DeleteBlob(id string) error {
	if err := assertShareID(id); err != nil {
		return err
	}
	return s.deleteBlob(id)
}

// Op runs one serialized state-machine operation on share id.
func (s *FileStore) Op(id string, op Op, req OpRequest) (OpReply, error) {
	if err := assertShareID(id); err != nil {
		return OpReply{}, err
	}
	var authHash string
	var authHashValid bool
	if req.Auth != "" {
		authHash, authHashValid = HashAuth(req.Auth)
	}

	var reply OpReply
	var nudgeServerID string
	err := s.withShareLock(id, func() error {
		now := s.now().UnixMilli()
		stored, err := s.readRecord(id)
		if err != nil {
			return err
		}
		var record *Record
		if stored != nil {
			record, err = s.settle(stored, now)
			if err != nil {
				return err
			}
		}
		outcome := ApplyOp(record, op, req, authHash, authHashValid, now)
		if outcome.Write != nil {
			encoded, err := json.Marshal(outcome.Write)
			if err != nil {
				return err
			}
			if err := s.writeAtomic(s.recordPath(id), encoded); err != nil {
				return err
			}
			if outcome.DeleteBlob {
				s.deleteBlobLater(id)
			}
			if outcome.Nudge {
				nudgeServerID = outcome.Write.ServerID
			}
		}
		reply = OpReply{Status: outcome.Status, Body: outcome.Body}
		return nil
	})
	if err != nil {
		return OpReply{}, err
	}
	if nudgeServerID != "" && s.nudge != nil {
		s.nudge(nudgeServerID, id)
	}
	return reply, nil
}

// Sweep runs one expiry, purge, and orphan-cleanup pass over the share directory.
func (s *FileStore) Sweep() {
	s.sweepMu.Lock()
	defer s.sweepMu.Unlock()

	entries, err := os.ReadDir(s.dir)
	if err != nil {
		log.Printf("[relay] share sweep failed: %v", err)
		return
	}
	present := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		present[e.Name()] = struct{}{}
	}
	now := s.now()

	for _, e := range entries {
		name := e.Name()
		match := shareFilePattern.FindStringSubmatch(name)
		if match != nil && match[2] == "json" {
			id := match[1]
			if err := s.withShareLock(id, func() error {
				rec, err := s.readRecord(id)
				if err != nil || rec == nil {
					return err
				}
				_, err = s.settle(rec, s.now().UnixMilli())
				return err
			}); err != nil && !errors.Is(err, os.ErrNotExist) {
				log.Printf("[relay] share sweep failed for %s: %v", name, err)
			}
			continue
		}

		orphanBlob := match != nil && match[2] == "blob"
		if orphanBlob {
			if _, hasJSON := present[match[1]+".json"]; hasJSON {
				orphanBlob = false
			}
		}
		if orphanBlob || strings.HasSuffix(name, ".tmp") {
			info, err := os.Stat(filepath.Join(s.dir, name))
			if err != nil {
				continue
			}
			if now.Sub(info.ModTime()) < OrphanAge {
				continue
			}
			if orphanBlob {
				id := match[1]
				_ = s.withShareLock(id, func() error {
					rec, err := s.readRecord(id)
					if err != nil || rec != nil {
						return err
					}
					return s.deleteBlob(id)
				})
			} else {
				_ = os.Remove(filepath.Join(s.dir, name))
			}
		}
	}
}

// Record reads the persisted record for id (exposed for tests).
func (s *FileStore) Record(id string) (*Record, error) {
	if err := assertShareID(id); err != nil {
		return nil, fmt.Errorf("record: %w", err)
	}
	return s.readRecord(id)
}
