package hooks

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Backend is the mailbox interface used by the HTTP routes.
type Backend interface {
	Inbound(serverID, hookID string, headers map[string]string, body []byte) (Reply, error)
	Host(serverID string, op HostOp, body map[string]any, ts int64) (Reply, error)
}

// AdmitFunc reserves memory and per-host concurrency for an inbound delivery before
// reading its body. Returns a release callback, or nil when busy.
type AdmitFunc func(serverID string, bytes int64) func()

// StoreLimits bounds relay-wide disk usage, memory in flight, and idle retention.
type StoreLimits struct {
	MaxBytes          int64
	MaxEvents         int
	MaxMailboxes      int
	MaxInflightBytes  int64
	MaxPendingPerHost int
	IdleDuration      time.Duration
}

// DefaultStoreLimits returns the default Node/Docker relay-wide mailbox limits.
func DefaultStoreLimits() StoreLimits {
	return StoreLimits{
		MaxBytes:          1024 * 1024 * 1024,
		MaxEvents:         20_000,
		MaxMailboxes:      10_000,
		MaxInflightBytes:  32 * 1024 * 1024,
		MaxPendingPerHost: 8,
		IdleDuration:      DefaultHookIdle,
	}
}

// StoreUsage exposes current relay-wide mailbox totals (used in tests).
type StoreUsage struct {
	Bytes         int64
	Events        int
	Mailboxes     int
	InflightBytes int64
}

// FileStoreOptions configures OpenFileStore.
type FileStoreOptions struct {
	Dir           string
	Nudge         func(serverID string)
	SweepInterval time.Duration
	Limits        StoreLimits
	Now           func() time.Time
	// WriteFile overrides synced temp-file writes (used in tests to simulate ENOSPC).
	WriteFile func(path string, data []byte) error
}

type mailboxUsage struct {
	bytes  int64
	events int
}

type refLock struct {
	mu   sync.Mutex
	refs int
}

var (
	eventKeyPattern  = regexp.MustCompile(`^event:(\d{12})$`)
	eventFilePattern = regexp.MustCompile(`^(\d{12})\.event$`)
)

// FileStore implements Backend and AdmitFunc backed by atomic per-host directories.
type FileStore struct {
	dir       string
	nudge     func(serverID string)
	limits    StoreLimits
	now       func() time.Time
	writeFile func(path string, data []byte) error

	// Per-host serialization locks.
	lockMu sync.Mutex
	locks  map[string]*refLock

	// Global usage, unsaved indexes, and admission counters.
	stateMu       sync.Mutex
	usage         map[string]mailboxUsage
	totalBytes    int64
	totalEvents   int
	unsaved       map[string]*MailboxMeta
	inflightBytes int64
	pendingByHost map[string]int

	sweepMu     sync.Mutex
	stopCh      chan struct{}
	stopOnce    sync.Once
	sweepDoneCh chan struct{}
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

func isDiskFull(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

func syncDir(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	_ = f.Sync()
	_ = f.Close()
}

func computeUsage(meta *MailboxMeta, metaBytes int) mailboxUsage {
	total := int64(metaBytes)
	for _, entry := range meta.Index {
		total += int64(entry.Size)
	}
	return mailboxUsage{bytes: total, events: len(meta.Index)}
}

// OpenFileStore initializes the hook mailbox directory, scans existing mailboxes
// into the relay-wide usage counters, and starts the periodic sweep.
func OpenFileStore(opts FileStoreOptions) (*FileStore, error) {
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return nil, err
	}
	limits := DefaultStoreLimits()
	if opts.Limits.MaxBytes > 0 {
		limits.MaxBytes = opts.Limits.MaxBytes
	}
	if opts.Limits.MaxEvents > 0 {
		limits.MaxEvents = opts.Limits.MaxEvents
	}
	if opts.Limits.MaxMailboxes > 0 {
		limits.MaxMailboxes = opts.Limits.MaxMailboxes
	}
	if opts.Limits.MaxInflightBytes > 0 {
		limits.MaxInflightBytes = opts.Limits.MaxInflightBytes
	}
	if opts.Limits.MaxPendingPerHost > 0 {
		limits.MaxPendingPerHost = opts.Limits.MaxPendingPerHost
	}
	if opts.Limits.IdleDuration > 0 {
		limits.IdleDuration = opts.Limits.IdleDuration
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
		dir:           opts.Dir,
		nudge:         opts.Nudge,
		limits:        limits,
		now:           opts.Now,
		writeFile:     writeFn,
		locks:         make(map[string]*refLock),
		usage:         make(map[string]mailboxUsage),
		unsaved:       make(map[string]*MailboxMeta),
		pendingByHost: make(map[string]int),
		stopCh:        make(chan struct{}),
		sweepDoneCh:   make(chan struct{}),
	}

	// Count existing mailboxes on disk against limits from startup.
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		if !ServerIDPattern.MatchString(name) {
			continue
		}
		meta, err := s.readMetaFile(name)
		if err == nil && meta != nil {
			b, _ := json.Marshal(meta)
			s.stateMu.Lock()
			s.setUsageLocked(name, computeUsage(meta, len(b)), true)
			s.stateMu.Unlock()
		}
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

// Usage returns the current relay-wide mailbox counters.
func (s *FileStore) Usage() StoreUsage {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return StoreUsage{
		Bytes:         s.totalBytes,
		Events:        s.totalEvents,
		Mailboxes:     len(s.usage),
		InflightBytes: s.inflightBytes,
	}
}

// Admit reserves memory and per-host queue capacity for one inbound delivery.
func (s *FileStore) Admit(serverID string, bytes int64) func() {
	s.stateMu.Lock()
	pending := s.pendingByHost[serverID]
	if pending >= s.limits.MaxPendingPerHost || s.inflightBytes+bytes > s.limits.MaxInflightBytes {
		s.stateMu.Unlock()
		return nil
	}
	s.inflightBytes += bytes
	s.pendingByHost[serverID] = pending + 1
	s.stateMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			s.stateMu.Lock()
			s.inflightBytes -= bytes
			left := s.pendingByHost[serverID] - 1
			if left > 0 {
				s.pendingByHost[serverID] = left
			} else {
				delete(s.pendingByHost, serverID)
			}
			s.stateMu.Unlock()
		})
	}
}

func (s *FileStore) withHostLock(serverID string, fn func() error) error {
	s.lockMu.Lock()
	rl := s.locks[serverID]
	if rl == nil {
		rl = &refLock{}
		s.locks[serverID] = rl
	}
	rl.refs++
	s.lockMu.Unlock()

	rl.mu.Lock()
	err := fn()
	rl.mu.Unlock()

	s.lockMu.Lock()
	rl.refs--
	if rl.refs == 0 {
		delete(s.locks, serverID)
	}
	s.lockMu.Unlock()
	return err
}

func (s *FileStore) folderOf(serverID string) (string, error) {
	if !ServerIDPattern.MatchString(serverID) {
		return "", errors.New("invalid server id")
	}
	return filepath.Join(s.dir, serverID), nil
}

func eventFileName(key string) (string, error) {
	m := eventKeyPattern.FindStringSubmatch(key)
	if m == nil {
		return "", errors.New("invalid event key")
	}
	return m[1] + ".event", nil
}

func (s *FileStore) setUsageLocked(serverID string, next mailboxUsage, present bool) {
	if prev, ok := s.usage[serverID]; ok {
		s.totalBytes -= prev.bytes
		s.totalEvents -= prev.events
	}
	if present {
		s.usage[serverID] = next
		s.totalBytes += next.bytes
		s.totalEvents += next.events
	} else {
		delete(s.usage, serverID)
	}
}

func (s *FileStore) writeAtomic(folder, target string, data []byte) error {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	temp := filepath.Join(folder, "."+hex.EncodeToString(rnd[:])+".tmp")
	if err := s.writeFile(temp, data); err != nil {
		_ = os.Remove(temp)
		return err
	}
	if err := os.Rename(temp, target); err != nil {
		_ = os.Remove(temp)
		return err
	}
	syncDir(folder)
	return nil
}

func (s *FileStore) readMetaFile(serverID string) (*MailboxMeta, error) {
	folder, err := s.folderOf(serverID)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(folder, "meta.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var meta MailboxMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		log.Printf("[relay] hook mailbox unreadable serverId=%s", serverID)
		return nil, nil
	}
	return normalizeMeta(&meta), nil
}

func (s *FileStore) writeMeta(serverID string, data []byte) error {
	folder, err := s.folderOf(serverID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return err
	}
	if err := s.writeAtomic(folder, filepath.Join(folder, "meta.json"), data); err != nil {
		return err
	}
	s.stateMu.Lock()
	delete(s.unsaved, serverID)
	s.stateMu.Unlock()
	return nil
}

func (s *FileStore) commitFor(serverID string, change MailboxChange) error {
	folder, err := s.folderOf(serverID)
	if err != nil {
		return err
	}
	if change.Meta == nil {
		if err := os.RemoveAll(folder); err != nil {
			return err
		}
		s.stateMu.Lock()
		delete(s.unsaved, serverID)
		s.setUsageLocked(serverID, mailboxUsage{}, false)
		s.stateMu.Unlock()
		return nil
	}

	encoded, err := json.Marshal(change.Meta)
	if err != nil {
		return err
	}
	next := computeUsage(change.Meta, len(encoded))

	s.stateMu.Lock()
	prev, hadPrev := s.usage[serverID]
	grows := !hadPrev || next.bytes > prev.bytes || next.events > prev.events
	if grows {
		if !hadPrev && len(s.usage) >= s.limits.MaxMailboxes {
			s.stateMu.Unlock()
			return ErrMailboxCapacity
		}
		if change.Put != nil {
			projectedBytes := s.totalBytes - prev.bytes + next.bytes
			projectedEvents := s.totalEvents - prev.events + next.events
			if projectedBytes > s.limits.MaxBytes || projectedEvents > s.limits.MaxEvents {
				s.stateMu.Unlock()
				return ErrMailboxCapacity
			}
		}
	}
	s.setUsageLocked(serverID, next, true)
	s.stateMu.Unlock()

	if change.Put != nil {
		fname, err := eventFileName(change.Put.Key)
		if err != nil {
			s.stateMu.Lock()
			s.setUsageLocked(serverID, prev, hadPrev)
			s.stateMu.Unlock()
			return err
		}
		eventPath := filepath.Join(folder, fname)
		if err := os.MkdirAll(folder, 0o700); err != nil {
			s.stateMu.Lock()
			s.setUsageLocked(serverID, prev, hadPrev)
			s.stateMu.Unlock()
			if isDiskFull(err) {
				return ErrMailboxCapacity
			}
			return err
		}
		if err := s.writeAtomic(folder, eventPath, change.Put.Blob); err != nil {
			_ = os.Remove(eventPath)
			s.stateMu.Lock()
			s.setUsageLocked(serverID, prev, hadPrev)
			s.stateMu.Unlock()
			if isDiskFull(err) {
				return ErrMailboxCapacity
			}
			return err
		}
		if err := s.writeMeta(serverID, encoded); err != nil {
			_ = os.Remove(eventPath)
			s.stateMu.Lock()
			s.setUsageLocked(serverID, prev, hadPrev)
			s.stateMu.Unlock()
			if isDiskFull(err) {
				return ErrMailboxCapacity
			}
			return err
		}
		return nil
	}

	for _, key := range change.Remove {
		fname, err := eventFileName(key)
		if err != nil {
			continue
		}
		if err := os.Remove(filepath.Join(folder, fname)); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("[relay] hook event delete failed: %v", err)
		}
	}
	s.stateMu.Lock()
	s.unsaved[serverID] = cloneMeta(change.Meta)
	s.stateMu.Unlock()

	if err := s.writeMeta(serverID, encoded); err != nil {
		log.Printf("[relay] hook mailbox index not written yet, kept in memory: %v", err)
	}
	return nil
}

type hostStore struct {
	parent   *FileStore
	serverID string
	folder   string
}

func (hs *hostStore) ReadMeta() (*MailboxMeta, error) {
	hs.parent.stateMu.Lock()
	kept := hs.parent.unsaved[hs.serverID]
	hs.parent.stateMu.Unlock()
	if kept != nil {
		return cloneMeta(kept), nil
	}
	return hs.parent.readMetaFile(hs.serverID)
}

func (hs *hostStore) ReadEvents(keys []string) (map[string][]byte, error) {
	out := make(map[string][]byte, len(keys))
	for _, key := range keys {
		fname, err := eventFileName(key)
		if err != nil {
			return nil, err
		}
		data, err := os.ReadFile(filepath.Join(hs.folder, fname))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		out[key] = data
	}
	return out, nil
}

func (hs *hostStore) Commit(change MailboxChange) error {
	return hs.parent.commitFor(hs.serverID, change)
}

func (s *FileStore) mailboxFor(serverID string, onNudge func()) (*Mailbox, error) {
	folder, err := s.folderOf(serverID)
	if err != nil {
		return nil, err
	}
	hs := &hostStore{parent: s, serverID: serverID, folder: folder}
	return NewMailbox(hs, onNudge, s.limits.IdleDuration, s.now), nil
}

// Inbound runs a serialized inbound delivery for serverID.
func (s *FileStore) Inbound(serverID, hookID string, headers map[string]string, body []byte) (Reply, error) {
	var reply Reply
	nudged := false
	err := s.withHostLock(serverID, func() error {
		mb, err := s.mailboxFor(serverID, func() { nudged = true })
		if err != nil {
			return err
		}
		reply, err = mb.Inbound(serverID, hookID, headers, body)
		return err
	})
	if err != nil {
		return Reply{}, err
	}
	if nudged && s.nudge != nil {
		s.nudge(serverID)
	}
	return reply, nil
}

// Host runs a serialized signed host call (sync, collect, ack) for serverID.
func (s *FileStore) Host(serverID string, op HostOp, body map[string]any, ts int64) (Reply, error) {
	var reply Reply
	err := s.withHostLock(serverID, func() error {
		mb, err := s.mailboxFor(serverID, nil)
		if err != nil {
			return err
		}
		reply, err = mb.Host(serverID, op, body, ts)
		return err
	})
	return reply, err
}

func (s *FileStore) reconcile(serverID string, present map[string]struct{}) error {
	s.stateMu.Lock()
	keptUnsaved := s.unsaved[serverID]
	s.stateMu.Unlock()

	var meta *MailboxMeta
	var err error
	if keptUnsaved != nil {
		meta = cloneMeta(keptUnsaved)
	} else {
		meta, err = s.readMetaFile(serverID)
		if err != nil || meta == nil {
			return err
		}
	}

	kept := make([]IndexEntry, 0, len(meta.Index))
	for _, entry := range meta.Index {
		fname, err := eventFileName(entry.Key)
		if err != nil {
			continue
		}
		if _, ok := present[fname]; ok {
			kept = append(kept, entry)
		}
	}
	if len(kept) != len(meta.Index) || keptUnsaved != nil {
		meta.Index = kept
		return s.commitFor(serverID, MailboxChange{Meta: meta})
	}
	return nil
}

func (s *FileStore) removeOrphans(serverID string) error {
	folder, err := s.folderOf(serverID)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(folder)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	s.stateMu.Lock()
	meta := s.unsaved[serverID]
	s.stateMu.Unlock()
	if meta == nil {
		meta, _ = s.readMetaFile(serverID)
	}

	indexed := make(map[string]struct{})
	if meta != nil {
		for _, entry := range meta.Index {
			if fname, err := eventFileName(entry.Key); err == nil {
				indexed[fname] = struct{}{}
			}
		}
	}

	now := s.now()
	for _, e := range entries {
		name := e.Name()
		_, isIndexed := indexed[name]
		stray := (eventFilePattern.MatchString(name) && !isIndexed) || strings.HasSuffix(name, ".tmp")
		if !stray {
			continue
		}
		info, err := os.Stat(filepath.Join(folder, name))
		if err == nil && now.Sub(info.ModTime()) >= OrphanAge {
			_ = os.Remove(filepath.Join(folder, name))
		}
	}

	if meta == nil {
		remaining, err := os.ReadDir(folder)
		if err == nil && len(remaining) == 0 {
			_ = os.RemoveAll(folder)
		}
	}
	return nil
}

func (s *FileStore) sweepMailbox(serverID string) {
	_ = s.withHostLock(serverID, func() error {
		folder, err := s.folderOf(serverID)
		if err != nil {
			return nil
		}
		present := make(map[string]struct{})
		if entries, err := os.ReadDir(folder); err == nil {
			for _, e := range entries {
				present[e.Name()] = struct{}{}
			}
		}
		if err := s.reconcile(serverID, present); err != nil {
			log.Printf("[relay] hook sweep failed for a mailbox: %v", err)
		} else if mb, err := s.mailboxFor(serverID, nil); err == nil {
			if err := mb.Wake(); err != nil {
				log.Printf("[relay] hook sweep failed for a mailbox: %v", err)
			}
		}
		if err := s.removeOrphans(serverID); err != nil {
			log.Printf("[relay] hook orphan cleanup failed for a mailbox: %v", err)
		}
		return nil
	})
}

// Sweep runs one expiry, idle-cleanup, reconciliation, and orphan-cleanup pass.
func (s *FileStore) Sweep() {
	s.sweepMu.Lock()
	defer s.sweepMu.Unlock()

	entries, err := os.ReadDir(s.dir)
	if err != nil {
		log.Printf("[relay] hook sweep failed: %v", err)
		return
	}
	for _, e := range entries {
		name := e.Name()
		if ServerIDPattern.MatchString(name) {
			s.sweepMailbox(name)
		}
	}
}

// ValidateServerDir checks if a mailbox folder exists for serverID (helper for tests).
func (s *FileStore) MailboxFiles(serverID string) ([]string, error) {
	folder, err := s.folderOf(serverID)
	if err != nil {
		return nil, fmt.Errorf("mailbox files: %w", err)
	}
	entries, err := os.ReadDir(folder)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out, nil
}
