// Package boltstore implements a transactional, single-file authdns.ZoneStore.
// One process owns the file. Remote replicas consume the same log via an
// application-provided read service or a shared transactional store.
package boltstore

import (
	"context"
	"encoding/binary"
	"encoding/json"

	"github.com/djylb/authdns"
	"go.etcd.io/bbolt"
)

// Store uses a dedicated bucket in an application-owned database.
type Store struct {
	// Retention is the number of recent revisions to keep. Zero selects 64.
	// Set it before use. A reader that is further behind loads the checkpoint,
	// and a secondary of an older version gets a full transfer.
	Retention uint64
	db        *bbolt.DB
	bucket    []byte
}

// New binds an isolated catalog to a named bucket. The caller closes db.
func New(db *bbolt.DB, bucket string) (*Store, error) {
	if db == nil || bucket == "" {
		return nil, authdns.ErrConfig
	}
	s := &Store{db: db, bucket: []byte(bucket)}
	var rebuild bool
	if err := db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(s.bucket)
		rebuild = b != nil && b.Bucket([]byte("current")) == nil
		return nil
	}); err != nil {
		return nil, err
	}
	if rebuild {
		if err := db.Update(s.rebuild); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Append commits a new revision and audit information in one write transaction.
func (s *Store) Append(ctx context.Context, e authdns.Entry) error {
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bbolt.Tx) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		b, createErr := tx.CreateBucketIfNotExists(s.bucket)
		if createErr != nil {
			return createErr
		}
		if e.Revision == 0 || e.Revision != b.Sequence()+1 {
			return authdns.ErrRevision
		}
		if seqErr := b.SetSequence(e.Revision); seqErr != nil {
			return seqErr
		}
		if err := b.Put(binary.BigEndian.AppendUint64(nil, e.Revision), data); err != nil {
			return err
		}
		live, err := b.CreateBucketIfNotExists([]byte("current"))
		if err != nil {
			return err
		}
		if err = materialize(live, e, data); err != nil {
			return err
		}
		keep := s.Retention
		if keep == 0 {
			keep = 64
		}
		if e.Revision > keep {
			c := b.Cursor()
			for k, _ := c.First(); len(k) == 8 && binary.BigEndian.Uint64(k) <= e.Revision-keep; k, _ = c.First() {
				if err = c.Delete(); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// Read returns an ordered, detached suffix of a consistent log.
func (s *Store) Read(ctx context.Context, after uint64) ([]authdns.Entry, error) {
	var out []authdns.Entry
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(s.bucket)
		if b == nil && after == 0 {
			return ctx.Err()
		}
		if b == nil || after > b.Sequence() {
			return authdns.ErrRevision
		}
		if after < b.Sequence() && b.Get(binary.BigEndian.AppendUint64(nil, after+1)) == nil {
			return authdns.ErrCompacted
		}
		for after < b.Sequence() {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			after++
			var e authdns.Entry
			if err := json.Unmarshal(b.Get(binary.BigEndian.AppendUint64(nil, after)), &e); err != nil {
				return err
			}
			if e.Revision != after {
				return authdns.ErrRevision
			}
			out = append(out, e)
		}
		return ctx.Err()
	})
	return out, err
}

// Checkpoint reads the latest live images and the commit cursor atomically.
func (s *Store) Checkpoint(ctx context.Context) ([]authdns.Entry, uint64, error) {
	var out []authdns.Entry
	var head uint64
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(s.bucket)
		if b == nil {
			return ctx.Err()
		}
		head = b.Sequence()
		live := b.Bucket([]byte("current"))
		if live == nil {
			return authdns.ErrRevision
		}
		return live.ForEach(func(k, v []byte) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var e authdns.Entry
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			if e.Origin != string(k) {
				return authdns.ErrRevision
			}
			out = append(out, e)
			return nil
		})
	})
	return out, head, err
}

// Reconstruct a missing checkpoint only when the complete journal survives.
func (s *Store) rebuild(tx *bbolt.Tx) error {
	b := tx.Bucket(s.bucket)
	if b == nil || b.Bucket([]byte("current")) != nil {
		return nil
	}
	live, err := b.CreateBucket([]byte("current"))
	if err != nil {
		return err
	}
	for i := range b.Sequence() {
		data := b.Get(binary.BigEndian.AppendUint64(nil, i+1))
		var e authdns.Entry
		if json.Unmarshal(data, &e) != nil || e.Revision != i+1 {
			return authdns.ErrRevision
		}
		if err = materialize(live, e, data); err != nil {
			return err
		}
	}
	return nil
}

func materialize(live *bbolt.Bucket, e authdns.Entry, data []byte) error {
	var err error
	key := []byte(e.Origin)
	if e.Remove {
		err = live.Delete(key)
	} else {
		if e.Renew {
			var previous authdns.Entry
			if err = json.Unmarshal(live.Get(key), &previous); err != nil {
				return err
			}
			full, renewErr := authdns.RenewEntry(previous, e)
			if renewErr != nil {
				return renewErr
			}
			data, err = json.Marshal(full)
			if err != nil {
				return err
			}
		}
		err = live.Put(key, data)
	}
	if err != nil {
		return err
	}
	return nil
}
