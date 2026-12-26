// Package sqlite implements a transactional zone log and versioned metadata
// for isolated views using the pure Go SQLite driver.
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/smart"
	// Register the SQLite database/sql driver.
	_ "modernc.org/sqlite"
)

// Store owns one connection pool and one view in the selected database.
type Store struct {
	// Retention is the number of recent revisions to keep. Zero selects 64.
	// Set it before use. A reader that is further behind loads the checkpoint,
	// and a secondary of an older version gets a full transfer.
	Retention uint64
	db        *sql.DB
	view      string
}

// Open creates the schema if necessary. Use a local disk and a trusted DSN.
func Open(ctx context.Context, dsn, view string) (*Store, error) {
	if dsn == "" || view == "" {
		return nil, authdns.ErrConfig
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	for _, stmt := range []string{
		"PRAGMA busy_timeout = 5000",
		"CREATE TABLE IF NOT EXISTS authdns_checkpoint (tenant TEXT PRIMARY KEY, rev INTEGER NOT NULL) WITHOUT ROWID",
		"CREATE TABLE IF NOT EXISTS authdns_live (tenant TEXT NOT NULL, name TEXT NOT NULL, body BLOB NOT NULL, PRIMARY KEY(tenant,name)) WITHOUT ROWID",
		"CREATE TABLE IF NOT EXISTS authdns_log (tenant TEXT NOT NULL, rev INTEGER NOT NULL, body BLOB NOT NULL, PRIMARY KEY(tenant,rev)) WITHOUT ROWID",
		"CREATE TABLE IF NOT EXISTS authdns_meta (tenant TEXT NOT NULL, name TEXT NOT NULL, rev INTEGER NOT NULL, body BLOB, PRIMARY KEY(tenant,name)) WITHOUT ROWID",
	} {
		if _, err = db.ExecContext(ctx, stmt); err != nil {
			return nil, errors.Join(err, db.Close())
		}
	}
	s := &Store{db: db, view: view}
	if err = s.ensureCheckpoint(ctx); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return s, nil
}

// Close releases all SQLite resources.
func (s *Store) Close() error { return s.db.Close() }

// Append advances the log and checkpoint in one transaction.
func (s *Store) Append(ctx context.Context, e authdns.Entry) error {
	if e.Revision == 0 || e.Revision > math.MaxInt64 {
		return authdns.ErrRevision
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = changed(tx.ExecContext(ctx, "INSERT INTO authdns_log SELECT ?,?,? WHERE ? = COALESCE((SELECT MAX(rev) FROM authdns_log WHERE tenant=?),0)+1", s.view, e.Revision, raw, e.Revision, s.view)); err != nil {
		return err
	}
	if err = s.materialize(ctx, tx, e, raw); err != nil {
		return err
	}
	if err = changed(tx.ExecContext(ctx, "UPDATE authdns_checkpoint SET rev=? WHERE tenant=? AND rev=?", e.Revision, s.view, e.Revision-1)); err != nil {
		return err
	}
	keep := s.Retention
	if keep == 0 {
		keep = 64
	}
	if e.Revision > keep {
		if _, err = tx.ExecContext(ctx, "DELETE FROM authdns_log WHERE tenant=? AND rev<=?", s.view, e.Revision-keep); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func changed(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return authdns.ErrRevision
	}
	return nil
}

// Read returns committed revisions after the cursor in one snapshot.
func (s *Store) Read(ctx context.Context, after uint64) ([]authdns.Entry, error) {
	if after > math.MaxInt64 {
		return nil, authdns.ErrRevision
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var head uint64
	if err = tx.QueryRowContext(ctx, "SELECT rev FROM authdns_checkpoint WHERE tenant=?", s.view).Scan(&head); err != nil {
		return nil, err
	}
	if after > head {
		return nil, authdns.ErrRevision
	}
	if after == head {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, "SELECT rev,body FROM authdns_log WHERE tenant=? AND rev>? ORDER BY rev", s.view, after)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var entries []authdns.Entry
	for rows.Next() {
		var rev uint64
		var raw []byte
		if err = rows.Scan(&rev, &raw); err != nil {
			return nil, err
		}
		var e authdns.Entry
		if err = json.Unmarshal(raw, &e); err != nil {
			return nil, err
		}
		if rev > after+1 && len(entries) == 0 {
			return nil, authdns.ErrCompacted
		}
		if rev != after+1 || e.Revision != rev {
			return nil, authdns.ErrRevision
		}
		entries = append(entries, e)
		after = rev
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if after != head {
		return nil, authdns.ErrRevision
	}
	return entries, nil
}

// Load returns metadata and its CAS revision. A nil body denotes a tombstone.
func (s *Store) Load(ctx context.Context, key string) ([]byte, uint64, error) {
	var body []byte
	var version uint64
	err := s.db.QueryRowContext(ctx, "SELECT body,rev FROM authdns_meta WHERE tenant=? AND name=?", s.view, key).Scan(&body, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, nil
	}
	return body, version, err
}

// Save writes metadata or a tombstone, preserving revision history on deletion.
func (s *Store) Save(ctx context.Context, key string, expected uint64, body []byte) error {
	if key == "" || expected >= math.MaxInt64 {
		return authdns.ErrRevision
	}
	if expected == 0 {
		return changed(s.db.ExecContext(ctx, "INSERT INTO authdns_meta VALUES(?,?,1,?) ON CONFLICT(tenant,name) DO NOTHING", s.view, key, body))
	}
	return changed(s.db.ExecContext(ctx, "UPDATE authdns_meta SET body=?,rev=rev+1 WHERE tenant=? AND name=? AND rev=?", body, s.view, key, expected))
}

// PublishHealth commits a full aggregation checkpoint including replay state.
func (s *Store) PublishHealth(ctx context.Context, f smart.HealthFrame) error {
	if err := new(smart.MemoryHealth).Publish(f.Image(nil)); err != nil {
		return err
	}
	f.AlgorithmVersion = smart.AlgorithmVersion
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return s.Save(ctx, "health", f.Generation-1, raw)
}

// Health restores the latest checkpoint for an aggregator or a query node.
func (s *Store) Health(ctx context.Context) (smart.HealthFrame, error) {
	var f smart.HealthFrame
	raw, v, err := s.Load(ctx, "health")
	if err != nil || v == 0 {
		return f, err
	}
	if err = json.Unmarshal(raw, &f); err != nil {
		return smart.HealthFrame{}, err
	}
	if f.Generation != v {
		return smart.HealthFrame{}, authdns.ErrRevision
	}
	return f, nil
}

// Snapshot implements smart.HealthSource. Acquire outside the query path. It
// returns an empty reader before the first PublishHealth.
func (s *Store) Snapshot(ctx context.Context, generation uint64) (smart.RuntimeReader, error) {
	f, err := s.Health(ctx)
	if err != nil {
		return nil, err
	}
	var h smart.MemoryHealth
	if f.Generation != 0 {
		if err = h.Publish(f.Image(nil)); err != nil {
			return nil, err
		}
	}
	return h.Snapshot(ctx, generation)
}

// Checkpoint reads the latest live images and the commit cursor atomically.
func (s *Store) Checkpoint(ctx context.Context) ([]authdns.Entry, uint64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var head uint64
	if err = tx.QueryRowContext(ctx, "SELECT rev FROM authdns_checkpoint WHERE tenant=?", s.view).Scan(&head); err != nil {
		return nil, 0, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT name,body FROM authdns_live WHERE tenant=?", s.view)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var entries []authdns.Entry
	for rows.Next() {
		var raw []byte
		var name string
		var e authdns.Entry
		if err = rows.Scan(&name, &raw); err != nil {
			return nil, 0, err
		}
		if err = json.Unmarshal(raw, &e); err != nil {
			return nil, 0, err
		}
		if name != e.Origin {
			return nil, 0, authdns.ErrRevision
		}
		entries = append(entries, e)
	}
	return entries, head, rows.Err()
}

// Reconstruct a missing checkpoint only when the complete journal survives.
func (s *Store) ensureCheckpoint(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO authdns_checkpoint SELECT ?,COALESCE(MAX(rev),0) FROM authdns_log WHERE tenant=?", s.view, s.view)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return tx.Commit()
	}
	var head uint64
	if err = tx.QueryRowContext(ctx, "SELECT rev FROM authdns_checkpoint WHERE tenant=?", s.view).Scan(&head); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM authdns_live WHERE tenant=?", s.view); err != nil {
		return err
	}
	for i := range head {
		var data []byte
		if err = tx.QueryRowContext(ctx, "SELECT body FROM authdns_log WHERE tenant=? AND rev=?", s.view, i+1).Scan(&data); err != nil {
			return err
		}
		var e authdns.Entry
		if json.Unmarshal(data, &e) != nil || e.Revision != i+1 {
			return authdns.ErrRevision
		}
		if err = s.materialize(ctx, tx, e, data); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) materialize(ctx context.Context, tx *sql.Tx, e authdns.Entry, raw []byte) error {
	var err error
	if e.Remove {
		_, err = tx.ExecContext(ctx, "DELETE FROM authdns_live WHERE tenant=? AND name=?", s.view, e.Origin)
	} else {
		if e.Renew {
			var previous authdns.Entry
			if err = tx.QueryRowContext(ctx, "SELECT body FROM authdns_live WHERE tenant=? AND name=?", s.view, e.Origin).Scan(&raw); err != nil {
				return err
			}
			if err = json.Unmarshal(raw, &previous); err != nil {
				return err
			}
			full, renewErr := authdns.RenewEntry(previous, e)
			if renewErr != nil {
				return renewErr
			}
			raw, err = json.Marshal(full)
			if err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO authdns_live VALUES(?,?,?)", s.view, e.Origin, raw)
	}
	if err != nil {
		return err
	}
	return nil
}
