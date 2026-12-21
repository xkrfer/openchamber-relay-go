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
	"time"
)

// Backend is the storage interface used by the share HTTP routes.
type Backend interface {
	PutBlob(id string, body []byte) error
	GetBlob(id string) (io.ReadCloser, error)
	DeleteBlob(id string) error
	Op(id string, op Op, req OpRequest) (OpReply, error)
}

// FileStoreOptions configures OpenFileStore.
type FileStoreOptions struct {
	Dir           string
	Nudge         func(serverID, shareID string)
	SweepInterval time.Duration
	Now           func() time.Time
}

// FileStore implements Backend using atomic files on disk (<id>.json + <id>.blob).
type FileStore struct {
	dir   string
	nudge func(serverID, shareID string)
	now   func() time.Time

	lockMu sync.Mutex
	locks  map[string]*refLock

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

// OpenFileStore creates the share directory, starts the periodic sweep, and returns a FileStore.
func OpenFileStore(opts FileStoreOptions) (*FileStore, error) {
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return nil, err
	}
	if opts.SweepInterval <= 0 {
		opts.SweepInterval = DefaultSweepInterval
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	s := &FileStore{
		dir:         opts.Dir,
		nudge:       opts.Nudge,
		now:         opts.Now,
		locks:       make(map[string]*refLock),
		stopCh:      make(chan struct{}),
		sweepDoneCh: make(chan struct{}),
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

func writeAtomic(dir, target string, data []byte) error {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	temp := filepath.Join(dir, "."+hex.EncodeToString(rnd[:])+".tmp")

	f, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(temp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(temp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(temp)
		return err
	}
	if err := os.Rename(temp, target); err != nil {
		_ = os.Remove(temp)
		return err
	}
	syncDir(dir)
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

func (s *FileStore) deleteBlob(id string) error {
	err := os.Remove(s.blobPath(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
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

// PutBlob writes the share ciphertext atomically.
func (s *FileStore) PutBlob(id string, body []byte) error {
	if err := assertShareID(id); err != nil {
		return err
	}
	return writeAtomic(s.dir, s.blobPath(id), body)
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
			if err := writeAtomic(s.dir, s.recordPath(id), encoded); err != nil {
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
