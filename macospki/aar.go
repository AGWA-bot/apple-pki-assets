package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ulikunitz/xz"
)

// Apple Archive (.aar) extraction.
//
// An archive is a sequence of entries. Each entry is a header, made of
// "AA01", a 16 bit header size and a list of fields, followed by the contents
// of the header's blob fields. A field is a 3 character key and a 1 character
// type that says how the value is encoded.
//
// MobileAsset ships "manifest" archives: the top level holds metadata entries
// (TYP=M) whose DAT blob is a pbzx-compressed archive of its own. One of them
// carries the files, later ones repeat the paths with their mode and SHA-256
// digest, which is how extracted files get verified here.

const maxPbzxOutput = 4 << 30

// IsAAR reports whether data starts with an Apple Archive entry.
func IsAAR(data []byte) bool {
	return bytes.HasPrefix(data, []byte("AA01")) || bytes.HasPrefix(data, []byte("YAA1"))
}

// ExtractResult summarises an extraction.
type ExtractResult struct {
	Files    int // files written
	Verified int // of those, how many matched a SHA-256 digest from the archive
}

// ExtractAAR unpacks an Apple Archive into dir.
func ExtractAAR(data []byte, dir string) (ExtractResult, error) {
	x := &aarExtractor{dir: dir, written: map[string]bool{}, verified: map[string]bool{}}
	if err := x.stream(data, 0); err != nil {
		return ExtractResult{}, err
	}
	return ExtractResult{Files: len(x.written), Verified: len(x.verified)}, nil
}

type aarExtractor struct {
	dir      string
	written  map[string]bool
	verified map[string]bool
}

type aarEntry struct {
	ints  map[string]uint64
	strs  map[string]string
	hash  map[string][]byte
	blobs map[string][]byte
}

func (x *aarExtractor) stream(data []byte, depth int) error {
	if depth > 4 {
		return errors.New("aar: archives nested too deeply")
	}
	r := &sliceReader{data: data}
	for !r.done() {
		e, err := readAAREntry(r)
		if err != nil {
			return err
		}
		switch e.ints["TYP"] {
		case 'M':
			if e.ints["YOP"] == 'M' {
				continue // index of the segments that follow; not needed to extract
			}
			payload, ok := e.blobs["DAT"]
			if !ok {
				continue
			}
			if bytes.HasPrefix(payload, []byte("pbzx")) {
				if payload, err = decodePbzx(payload); err != nil {
					return err
				}
			}
			if err := x.stream(payload, depth+1); err != nil {
				return err
			}
		case 'D':
			path, err := x.path(e)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(path, 0o755); err != nil {
				return err
			}
		case 'F':
			if err := x.file(e); err != nil {
				return err
			}
		default:
			// Links, devices and the like do not occur in asset archives.
			return fmt.Errorf("aar: unsupported entry type %q (%s)", rune(e.ints["TYP"]), e.strs["PAT"])
		}
	}
	return nil
}

func (x *aarExtractor) file(e *aarEntry) error {
	path, err := x.path(e)
	if err != nil {
		return err
	}
	if content, ok := e.blobs["DAT"]; ok {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, content, 0o644); err != nil {
			return err
		}
		x.written[path] = true
	}
	if want, ok := e.hash["SH2"]; ok {
		if !x.written[path] {
			return fmt.Errorf("aar: digest for %s, which is not in the archive", e.strs["PAT"])
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		f.Close()
		if err != nil {
			return err
		}
		if !bytes.Equal(h.Sum(nil), want) {
			return fmt.Errorf("aar: SHA-256 mismatch for %s", e.strs["PAT"])
		}
		x.verified[path] = true
	}
	return nil
}

// path maps an entry's archive path into the destination directory, refusing
// anything that would land outside of it.
func (x *aarExtractor) path(e *aarEntry) (string, error) {
	p, ok := e.strs["PAT"]
	if !ok {
		return "", errors.New("aar: entry without a path")
	}
	if p == "" {
		return x.dir, nil
	}
	if !filepath.IsLocal(filepath.FromSlash(p)) {
		return "", fmt.Errorf("aar: unsafe path %q", p)
	}
	return filepath.Join(x.dir, filepath.FromSlash(p)), nil
}

func readAAREntry(r *sliceReader) (*aarEntry, error) {
	head, err := r.next(6)
	if err != nil {
		return nil, fmt.Errorf("aar: %w", err)
	}
	if !IsAAR(head) {
		return nil, errors.New("aar: bad entry magic")
	}
	size := int(binary.LittleEndian.Uint16(head[4:]))
	if size < 6 {
		return nil, errors.New("aar: bad header size")
	}
	fields, err := r.next(size - 6)
	if err != nil {
		return nil, fmt.Errorf("aar: %w", err)
	}

	e := &aarEntry{
		ints:  map[string]uint64{},
		strs:  map[string]string{},
		hash:  map[string][]byte{},
		blobs: map[string][]byte{},
	}
	type blobRef struct {
		key  string
		size uint64
	}
	var blobRefs []blobRef

	f := &sliceReader{data: fields}
	uintField := func(n int) (uint64, error) {
		b, err := f.next(n)
		if err != nil {
			return 0, err
		}
		var v uint64
		for i := n - 1; i >= 0; i-- {
			v = v<<8 | uint64(b[i])
		}
		return v, nil
	}
	for !f.done() {
		tag, err := f.next(4)
		if err != nil {
			return nil, fmt.Errorf("aar: %w", err)
		}
		key, kind := string(tag[:3]), tag[3]
		switch kind {
		case '*': // flag, no value
			e.ints[key] = 1
		case '1', '2', '4', '8':
			e.ints[key], err = uintField(int(kind - '0'))
		case 'S': // timestamp, seconds
			_, err = f.next(8)
		case 'T': // timestamp, seconds and nanoseconds
			_, err = f.next(12)
		case 'P':
			var n uint64
			var s []byte
			if n, err = uintField(2); err == nil {
				if s, err = f.next(int(n)); err == nil {
					e.strs[key] = string(s)
				}
			}
		case 'F', 'G', 'H', 'I', 'J': // CRC32, SHA-1, SHA-256, SHA-384, SHA-512
			n := map[byte]int{'F': 4, 'G': 20, 'H': 32, 'I': 48, 'J': 64}[kind]
			e.hash[key], err = f.next(n)
		case 'A', 'B', 'C': // blob with a 2, 4 or 8 byte size; contents follow the header
			var n uint64
			n, err = uintField(map[byte]int{'A': 2, 'B': 4, 'C': 8}[kind])
			blobRefs = append(blobRefs, blobRef{key, n})
		default:
			return nil, fmt.Errorf("aar: unknown field type %q in %s", kind, key)
		}
		if err != nil {
			return nil, fmt.Errorf("aar: field %s: %w", key, err)
		}
	}
	for _, b := range blobRefs {
		if b.size > uint64(len(r.data)) {
			return nil, errors.New("aar: blob larger than the archive")
		}
		content, err := r.next(int(b.size))
		if err != nil {
			return nil, fmt.Errorf("aar: blob %s: %w", b.key, err)
		}
		e.blobs[b.key] = content
	}
	return e, nil
}

// decodePbzx decompresses a pbzx stream: "pbzx", a 64 bit block size, then
// chunks of {plain size, stored size, data} where data is an xz stream unless
// it is stored uncompressed. Integers are big endian.
func decodePbzx(data []byte) ([]byte, error) {
	r := &sliceReader{data: data}
	if head, err := r.next(12); err != nil || string(head[:4]) != "pbzx" {
		return nil, errors.New("pbzx: bad header")
	}
	var out bytes.Buffer
	for !r.done() {
		head, err := r.next(16)
		if err != nil {
			return nil, fmt.Errorf("pbzx: %w", err)
		}
		plainSize := binary.BigEndian.Uint64(head[:8])
		storedSize := binary.BigEndian.Uint64(head[8:])
		if storedSize > uint64(len(data)) || plainSize > maxPbzxOutput-uint64(out.Len()) {
			return nil, errors.New("pbzx: implausible chunk size")
		}
		chunk, err := r.next(int(storedSize))
		if err != nil {
			return nil, fmt.Errorf("pbzx: %w", err)
		}
		if !bytes.HasPrefix(chunk, []byte("\xfd7zXZ\x00")) {
			if storedSize != plainSize {
				return nil, errors.New("pbzx: chunk is neither xz nor stored")
			}
			out.Write(chunk)
			continue
		}
		xr, err := xz.NewReader(bytes.NewReader(chunk))
		if err != nil {
			return nil, fmt.Errorf("pbzx: %w", err)
		}
		// One byte more than announced, so that an oversized chunk is noticed.
		n, err := io.Copy(&out, io.LimitReader(xr, int64(plainSize)+1))
		if err != nil {
			return nil, fmt.Errorf("pbzx: %w", err)
		}
		if uint64(n) != plainSize {
			return nil, errors.New("pbzx: chunk size mismatch")
		}
	}
	return out.Bytes(), nil
}
