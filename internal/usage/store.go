package usage

import (
	"database/sql"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/xkrfer/openchamber-relay-go/migrations"
)

// Store persists per-server daily usage counters in SQLite.
type Store struct {
	mu          sync.Mutex
	db          *sql.DB
	touchServer *sql.Stmt
	upsertUsage *sql.Stmt
	selectUsage *sql.Stmt
	now         func() time.Time
}

// OpenStore opens or creates a SQLite usage database at path (or ":memory:")
// and applies all embedded SQL migrations.
func OpenStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", path, err)
	}
	// SQLite works best with a single writer connection; serializing on a single
	// pooled connection avoids SQLITE_BUSY under concurrent flushes and works cleanly with :memory:.
	db.SetMaxOpenConns(1)

	if _, err := db.Exec(`PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("configure sqlite pragmas: %w", err)
	}

	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("read migrations: %w", err)
	}
	var files []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".sql") {
			files = append(files, entry.Name())
		}
	}
	sort.Strings(files)
	for _, file := range files {
		sqlBytes, err := fs.ReadFile(migrations.FS, file)
		if err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("read migration %s: %w", file, err)
		}
		if _, err := db.Exec(string(sqlBytes)); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply migration %s: %w", file, err)
		}
	}

	touchServer, err := db.Prepare(
		`INSERT INTO relay_servers (server_id, first_seen_at, last_seen_at) VALUES (?, ?, ?) ` +
			`ON CONFLICT(server_id) DO UPDATE SET ` +
			`first_seen_at = MIN(first_seen_at, excluded.first_seen_at), ` +
			`last_seen_at = excluded.last_seen_at`,
	)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("prepare touchServer: %w", err)
	}

	upsertUsage, err := db.Prepare(
		`INSERT INTO relay_daily_usage ` +
			`(usage_date, server_id, bytes_up, bytes_down, client_connects, peak_concurrent_clients, messages) ` +
			`VALUES (?, ?, ?, ?, ?, ?, ?) ` +
			`ON CONFLICT(usage_date, server_id) DO UPDATE SET ` +
			`bytes_up = bytes_up + excluded.bytes_up, ` +
			`bytes_down = bytes_down + excluded.bytes_down, ` +
			`client_connects = client_connects + excluded.client_connects, ` +
			`peak_concurrent_clients = MAX(peak_concurrent_clients, excluded.peak_concurrent_clients), ` +
			`messages = messages + excluded.messages`,
	)
	if err != nil {
		_ = touchServer.Close()
		_ = db.Close()
		return nil, fmt.Errorf("prepare upsertUsage: %w", err)
	}

	selectUsage, err := db.Prepare(
		`SELECT usage_date, bytes_up, bytes_down, client_connects, peak_concurrent_clients ` +
			`FROM relay_daily_usage WHERE server_id = ? ORDER BY usage_date DESC`,
	)
	if err != nil {
		_ = touchServer.Close()
		_ = upsertUsage.Close()
		_ = db.Close()
		return nil, fmt.Errorf("prepare selectUsage: %w", err)
	}

	return &Store{
		db:          db,
		touchServer: touchServer,
		upsertUsage: upsertUsage,
		selectUsage: selectUsage,
		now:         time.Now,
	}, nil
}

// Flush persists a non-empty usage delta for serverID.
func (s *Store) Flush(serverID string, delta Delta) error {
	if delta.IsEmpty() {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	nowMs := s.now().UnixMilli()
	nowSec := nowMs / 1000
	if _, err := s.touchServer.Exec(serverID, nowSec, nowSec); err != nil {
		return err
	}
	_, err := s.upsertUsage.Exec(
		UTCUsageDate(nowMs),
		serverID,
		delta.BytesUp,
		delta.BytesDown,
		delta.ClientConnects,
		delta.PeakConcurrentClients,
		delta.Messages,
	)
	return err
}

// ReadUsage returns daily usage rows for serverID ordered newest first.
func (s *Store) ReadUsage(serverID string) ([]Row, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rows, err := s.selectUsage.Query(serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Row, 0)
	for rows.Next() {
		var r Row
		if err := rows.Scan(&r.UsageDate, &r.BytesUp, &r.BytesDown, &r.ClientConnects, &r.PeakConcurrentClients); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Close closes the prepared statements and database.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.touchServer.Close()
	_ = s.upsertUsage.Close()
	_ = s.selectUsage.Close()
	return s.db.Close()
}
