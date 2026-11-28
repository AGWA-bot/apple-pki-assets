package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// Apple Encrypted Archive (AEA) decryption for the one profile MobileAsset
// uses: profile 1, HKDF-SHA256 / AES-256-CTR / HMAC-SHA256 with a symmetric
// key and no signature.
//
// Layout:
//
//	"AEA1" | profile (3 bytes) | scrypt strength (1) | auth data size (4) | auth data
//	salt (32) | root header HMAC (32) | encrypted root header (48) | cluster 0 HMAC (32)
//	then per cluster:
//	  encrypted cluster header: one {plain size, stored size, checksum} per segment
//	  next cluster HMAC (32) | segment HMACs (32 each) | encrypted segments
//
// Everything is authenticated before it is decrypted.

const (
	aeaMagic            = "AEA1"
	aeaProfileSymmetric = 1
	aeaMACSize          = 32
	aeaRootHeaderSize   = 48
	aeaDerivedKeySize   = 32 + 32 + 16 // HMAC key, AES-256 key, CTR IV

	aeaMaxSegmentSize        = 64 << 20
	aeaMaxSegmentsPerCluster = 1 << 16

	aeaChecksumNone     = 0
	aeaChecksumMurmur64 = 1
	aeaChecksumSHA256   = 2
)

// IsAEA reports whether data starts with the AEA magic.
func IsAEA(data []byte) bool { return bytes.HasPrefix(data, []byte(aeaMagic)) }

// DecryptAEA authenticates and decrypts a whole AEA container.
func DecryptAEA(data, key []byte) ([]byte, error) {
	r := &sliceReader{data: data}

	head, err := r.next(12)
	if err != nil || string(head[:4]) != aeaMagic {
		return nil, errors.New("aea: not an AEA container")
	}
	profileAndScrypt := head[4:8]
	if profile := uint32(head[4]) | uint32(head[5])<<8 | uint32(head[6])<<16; profile != aeaProfileSymmetric {
		return nil, fmt.Errorf("aea: unsupported profile %d (only symmetric-key archives are supported)", profile)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("aea: key is %d bytes, want 32", len(key))
	}
	authData, err := r.next(int(binary.LittleEndian.Uint32(head[8:12])))
	if err != nil {
		return nil, err
	}
	salt, err := r.next(32)
	if err != nil {
		return nil, err
	}
	rootMAC, err := r.next(aeaMACSize)
	if err != nil {
		return nil, err
	}
	rootEnc, err := r.next(aeaRootHeaderSize)
	if err != nil {
		return nil, err
	}
	clusterMAC, err := r.next(aeaMACSize)
	if err != nil {
		return nil, err
	}

	mainKey := hkdfSHA256(key, salt, append([]byte("AEA_AMK"), profileAndScrypt...), 32)

	rootKey := hkdfSHA256(mainKey, nil, []byte("AEA_RHEK"), aeaDerivedKeySize)
	root, err := aeaOpen(rootKey, rootEnc, rootMAC, clusterMAC, authData)
	if err != nil {
		return nil, fmt.Errorf("aea: root header: %w (wrong key?)", err)
	}
	originalSize := binary.LittleEndian.Uint64(root[0:8])
	segmentSize := binary.LittleEndian.Uint32(root[16:20])
	segmentsPerCluster := binary.LittleEndian.Uint32(root[20:24])
	compression := root[24]
	checksumAlg := root[25]

	var checksumSize int
	switch checksumAlg {
	case aeaChecksumNone:
	case aeaChecksumMurmur64:
		checksumSize = 8
	case aeaChecksumSHA256:
		checksumSize = 32
	default:
		return nil, fmt.Errorf("aea: unknown checksum algorithm %d", checksumAlg)
	}
	if segmentSize == 0 || segmentSize > aeaMaxSegmentSize ||
		segmentsPerCluster == 0 || segmentsPerCluster > aeaMaxSegmentsPerCluster {
		return nil, errors.New("aea: implausible segment layout")
	}

	entrySize := 8 + checksumSize
	out := make([]byte, 0, min(originalSize, uint64(len(data))))

	for cluster := uint32(0); uint64(len(out)) < originalSize; cluster++ {
		clusterKey := hkdfSHA256(mainKey, nil, binary.LittleEndian.AppendUint32([]byte("AEA_CK"), cluster), 32)
		headerKey := hkdfSHA256(clusterKey, nil, []byte("AEA_CHEK"), aeaDerivedKeySize)

		headerEnc, err := r.next(int(segmentsPerCluster) * entrySize)
		if err != nil {
			return nil, err
		}
		nextClusterMAC, err := r.next(aeaMACSize)
		if err != nil {
			return nil, err
		}
		segmentMACs, err := r.next(int(segmentsPerCluster) * aeaMACSize)
		if err != nil {
			return nil, err
		}
		header, err := aeaOpen(headerKey, headerEnc, clusterMAC, nextClusterMAC, segmentMACs)
		if err != nil {
			return nil, fmt.Errorf("aea: cluster %d header: %w", cluster, err)
		}
		clusterMAC = nextClusterMAC

		for seg := uint32(0); seg < segmentsPerCluster && uint64(len(out)) < originalSize; seg++ {
			entry := header[int(seg)*entrySize:][:entrySize]
			plainSize := binary.LittleEndian.Uint32(entry[0:4])
			storedSize := binary.LittleEndian.Uint32(entry[4:8])
			if plainSize == 0 || plainSize > segmentSize || uint64(plainSize) > originalSize-uint64(len(out)) {
				return nil, fmt.Errorf("aea: cluster %d segment %d: bad size", cluster, seg)
			}
			segEnc, err := r.next(int(storedSize))
			if err != nil {
				return nil, err
			}
			segKey := hkdfSHA256(clusterKey, nil, binary.LittleEndian.AppendUint32([]byte("AEA_SK"), seg), aeaDerivedKeySize)
			plain, err := aeaOpen(segKey, segEnc, segmentMACs[int(seg)*aeaMACSize:][:aeaMACSize])
			if err != nil {
				return nil, fmt.Errorf("aea: cluster %d segment %d: %w", cluster, seg, err)
			}
			if storedSize != plainSize {
				// The segment is compressed. MobileAsset archives carry
				// payloads that are already compressed, so their segments
				// are stored as-is and no decompressor is needed here.
				return nil, fmt.Errorf("aea: cluster %d segment %d is compressed with algorithm %q, which is not supported",
					cluster, seg, compression)
			}
			if checksumAlg == aeaChecksumSHA256 {
				if sum := sha256.Sum256(plain); !bytes.Equal(sum[:], entry[8:]) {
					return nil, fmt.Errorf("aea: cluster %d segment %d: checksum mismatch", cluster, seg)
				}
			}
			out = append(out, plain...)
		}
	}
	return out, nil
}

// aeaOpen verifies mac over ciphertext and the associated data, then decrypts.
// key is the 80 byte HMAC key | AES-256 key | CTR IV blob AEA derives for
// every header and segment.
func aeaOpen(key, ciphertext, mac []byte, aad ...[]byte) ([]byte, error) {
	macKey, aesKey, iv := key[:32], key[32:64], key[64:80]

	h := hmac.New(sha256.New, macKey)
	var aadLen uint64
	for _, a := range aad {
		h.Write(a)
		aadLen += uint64(len(a))
	}
	h.Write(ciphertext)
	h.Write(binary.LittleEndian.AppendUint64(nil, aadLen))
	if !hmac.Equal(h.Sum(nil), mac) {
		return nil, errors.New("authentication failed")
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(ciphertext))
	cipher.NewCTR(block, iv).XORKeyStream(plain, ciphertext)
	return plain, nil
}

// hkdfSHA256 is HKDF (RFC 5869) with SHA-256.
func hkdfSHA256(secret, salt, info []byte, size int) []byte {
	if salt == nil {
		salt = make([]byte, sha256.Size)
	}
	extract := hmac.New(sha256.New, salt)
	extract.Write(secret)
	prk := extract.Sum(nil)

	var out, block []byte
	for counter := byte(1); len(out) < size; counter++ {
		expand := hmac.New(sha256.New, prk)
		expand.Write(block)
		expand.Write(info)
		expand.Write([]byte{counter})
		block = expand.Sum(nil)
		out = append(out, block...)
	}
	return out[:size]
}

// sliceReader hands out consecutive sub-slices of a buffer.
type sliceReader struct {
	data []byte
	off  int
}

func (r *sliceReader) next(n int) ([]byte, error) {
	if n < 0 || n > len(r.data)-r.off {
		return nil, errors.New("unexpected end of data")
	}
	b := r.data[r.off : r.off+n]
	r.off += n
	return b, nil
}

func (r *sliceReader) done() bool { return r.off >= len(r.data) }
