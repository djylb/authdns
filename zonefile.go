package authdns

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"slices"
	"strings"

	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/miekg/dns"
)

// ImportLimits bounds administrative zone-file work. Zero values select 32 MiB
// and 1,000,000 records, and negative values are an error. ParseMaster charges
// included files against the same byte budget.
type ImportLimits struct {
	Bytes   int64
	Records int
}

// ParseZone reads standard master-file syntax, preserving apex authority and
// unknown RFC 3597 records. Compile performs cross-record semantic validation.
func ParseZone(reader io.Reader, origin string, limits ImportLimits) ([]dns.RR, error) {
	if reader == nil {
		return nil, ErrZone
	}
	limits, err := limits.normalized()
	if err != nil {
		return nil, err
	}
	budget := masterFiles{left: limits.Bytes}
	data, err := budget.read(reader)
	if err != nil {
		return nil, err
	}
	// Detect directives only at the first non-space character of a line. TXT
	// data containing these strings is ordinary data and remains importable.
	for line := range strings.SplitSeq(string(data), "\n") {
		trimmed := strings.ToUpper(strings.TrimSpace(line))
		if strings.HasPrefix(trimmed, "$INCLUDE") || strings.HasPrefix(trimmed, "$GENERATE") {
			return nil, fmt.Errorf("%w: external or generated directive", ErrZone)
		}
	}
	return parseMaster(bytes.NewReader(data), origin, "", nil, limits)
}

func (l ImportLimits) normalized() (ImportLimits, error) {
	if l.Bytes < 0 || l.Records < 0 {
		return l, fmt.Errorf("%w: negative import limit", ErrConfig)
	}
	if l.Bytes == 0 {
		l.Bytes = 32 << 20
	}
	if l.Records == 0 {
		l.Records = 1_000_000
	}
	l.Bytes = min(l.Bytes, math.MaxInt64-1)
	return l, nil
}

type masterFiles struct {
	source fs.FS
	left   int64
}

func (m *masterFiles) read(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, m.left+1))
	if err != nil {
		return nil, err
	}
	m.left -= int64(len(data))
	if m.left < 0 {
		return nil, fmt.Errorf("%w: zone file size limit", ErrZone)
	}
	return data, nil
}

type masterFile struct {
	*bytes.Reader
	info fs.FileInfo
}

func (m masterFile) Stat() (fs.FileInfo, error) { return m.info, nil }
func (masterFile) Close() error                 { return nil }

func (m *masterFiles) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, fs.ErrInvalid
	}
	f, err := m.source.Open(name)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.Join(fs.ErrInvalid, err, f.Close())
	}
	data, err := m.read(f)
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	return masterFile{Reader: bytes.NewReader(data), info: info}, nil
}

// ParseMaster enables $INCLUDE and $GENERATE inside the supplied filesystem.
// Use os.Root.FS for confinement on disk. The caller controls the root.
// Included paths are relative to their containing file.
func ParseMaster(source fs.FS, path, origin string, limits ImportLimits) ([]dns.RR, error) {
	if source == nil {
		return nil, ErrZone
	}
	limits, err := limits.normalized()
	if err != nil {
		return nil, err
	}
	files := &masterFiles{source: source, left: limits.Bytes}
	f, err := files.Open(path)
	if err != nil {
		return nil, err
	}
	return parseMaster(f, origin, path, files, limits)
}

func parseMaster(reader io.Reader, origin, path string, files fs.FS, limits ImportLimits) ([]dns.RR, error) {
	canonical, err := Name(origin)
	if err != nil {
		return nil, err
	}
	parser := dns.NewZoneParser(reader, canonical, path)
	if files != nil {
		parser.SetIncludeFS(files)
		parser.SetIncludeAllowed(true)
	}
	parser.SetDefaultTTL(300)
	var records []dns.RR
	for rr, ok := parser.Next(); ok; rr, ok = parser.Next() {
		if len(records) >= limits.Records {
			return nil, fmt.Errorf("%w: zone record count limit", ErrZone)
		}
		if err = normalizeRecord(rr); err != nil {
			return nil, err
		}
		if rr.Header().Class != dns.ClassINET || !dns.IsSubDomain(canonical, rr.Header().Name) {
			return nil, fmt.Errorf("%w: out-of-zone or non-IN record", ErrZone)
		}
		records = append(records, rr)
	}
	if err = parser.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrZone, err)
	}
	return records, nil
}

// WriteZone writes deterministic absolute records; it never rewrites authority.
func WriteZone(writer io.Writer, records []dns.RR) error {
	if slices.ContainsFunc(records, rrcheck.IsNil) {
		return fmt.Errorf("%w: nil export record", ErrZone)
	}
	for _, rr := range sortedRecords(records) {
		if _, err := fmt.Fprintln(writer, rr.String()); err != nil {
			return err
		}
	}
	return nil
}
