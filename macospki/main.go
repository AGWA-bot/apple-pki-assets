// Command macospki downloads Apple's PKI assets: the trust store and the
// trust supplementals (certificate pinning rules, CT logs, ...) that Apple
// platforms receive over the air.
//
// The assets are located by asking Pallas, Apple's asset server, which answers
// with a signed list of download URLs, digests and decryption keys.
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultURL = "https://gdmf.apple.com/v2/assets"

	// The audience mobileassetd on macOS uses for PKI assets ("macOS Mobile
	// Asset Customer", as logged on macOS 26.7). The iOS counterpart,
	// 0c88076f-c292-4dad-95e7-304db9d29d34, currently serves the same assets.
	// The software update audiences do not carry them.
	defaultAudience = "02d8e57e-dd1c-4090-aa50-b4ed2aef0062"

	defaultTypes = "com.apple.MobileAsset.PKITrustStore,com.apple.MobileAsset.PKITrustSupplementals"

	maxDownloadSize = 1 << 30
)

func main() {
	var (
		outDir   = flag.String("o", "pki-assets", "output `directory`")
		url      = flag.String("url", defaultURL, "Pallas endpoint")
		audience = flag.String("audience", defaultAudience, "asset audience `UUID`")
		types    = flag.String("types", defaultTypes, "comma separated asset `types`")
		list     = flag.Bool("list", false, "print the server's asset listings as JSON and exit")
		extract  = flag.Bool("extract", true, "decrypt and unpack downloaded archives")
	)
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: %s [flags]\n\nDownloads Apple's PKI assets from Pallas.\n\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	client := NewPallasClient(*url)
	failed := false
	for _, assetType := range strings.Split(*types, ",") {
		assetType = strings.TrimSpace(assetType)
		if assetType == "" {
			continue
		}
		if err := run(ctx, client, assetType, *audience, *outDir, *list, *extract); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", assetType, err)
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
}

func run(ctx context.Context, client *PallasClient, assetType, audience, outDir string, list, extract bool) error {
	resp, err := client.Query(ctx, assetType, audience)
	if err != nil {
		return err
	}
	var listing bytes.Buffer
	if err := json.Indent(&listing, resp.Raw, "", "  "); err != nil {
		return err
	}
	listing.WriteByte('\n')
	if list {
		_, err := os.Stdout.Write(listing.Bytes())
		return err
	}

	fmt.Printf("%s: %d asset(s), posted %s\n", assetType, len(resp.Assets), resp.PostingDate)
	if !filepath.IsLocal(assetType) {
		return fmt.Errorf("unsafe asset type name %q", assetType)
	}
	dir := filepath.Join(outDir, assetType)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "assets.json"), listing.Bytes(), 0o644); err != nil {
		return err
	}

	var errs []error
	for _, asset := range resp.Assets {
		name := path.Base(asset.RelativePath)
		if name == "." || name == "/" || !filepath.IsLocal(name) {
			errs = append(errs, fmt.Errorf("unsafe asset path %q", asset.RelativePath))
			continue
		}
		file := filepath.Join(dir, name)
		fresh, err := download(ctx, asset, file)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		status := "downloaded"
		if !fresh {
			status = "up to date"
		}
		fmt.Printf("  %s (%d bytes, build %s): %s\n", file, asset.DownloadSize, asset.Build, status)

		if !extract {
			continue
		}
		dest := strings.TrimSuffix(file, filepath.Ext(file))
		summary, err := unpack(asset, file, dest)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		fmt.Printf("    unpacked to %s (%s)\n", dest, summary)
	}
	return errors.Join(errs...)
}

// download fetches an asset to file and checks it against the size and digest
// from the signed listing. A file that already matches is left alone; fresh
// reports whether a download took place.
func download(ctx context.Context, asset Asset, file string) (fresh bool, err error) {
	var newHash func() hash.Hash
	switch asset.MeasurementAlgorithm {
	case "SHA-1":
		newHash = sha1.New
	case "SHA-256":
		newHash = sha256.New
	default:
		return false, fmt.Errorf("unsupported measurement algorithm %q", asset.MeasurementAlgorithm)
	}
	if len(asset.Measurement) != newHash().Size() {
		return false, errors.New("listing has no usable digest for this asset")
	}
	if !strings.HasPrefix(asset.URL(), "https://") {
		return false, fmt.Errorf("refusing non-HTTPS URL %q", asset.URL())
	}
	if asset.DownloadSize <= 0 || asset.DownloadSize > maxDownloadSize {
		return false, fmt.Errorf("implausible download size %d", asset.DownloadSize)
	}

	if f, err := os.Open(file); err == nil {
		h := newHash()
		_, err = io.Copy(h, f)
		f.Close()
		if err == nil && bytes.Equal(h.Sum(nil), asset.Measurement) {
			return false, nil
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, asset.URL(), nil)
	if err != nil {
		return false, err
	}
	// The CDN is served with a publicly trusted certificate, and the content
	// is verified against the signed digest below.
	httpClient := &http.Client{Timeout: 10 * time.Minute}
	resp, err := httpClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("GET %s: %s", asset.URL(), resp.Status)
	}

	tmp, err := os.CreateTemp(filepath.Dir(file), filepath.Base(file)+".*.part")
	if err != nil {
		return false, err
	}
	defer func() {
		tmp.Close()
		if err != nil {
			os.Remove(tmp.Name())
		}
	}()

	h := newHash()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, asset.DownloadSize+1))
	if err != nil {
		return false, err
	}
	if n != asset.DownloadSize {
		return false, fmt.Errorf("downloaded %d bytes, listing says %d", n, asset.DownloadSize)
	}
	if !bytes.Equal(h.Sum(nil), asset.Measurement) {
		return false, fmt.Errorf("%s digest does not match the listing", asset.MeasurementAlgorithm)
	}
	if err := tmp.Chmod(0o644); err != nil {
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	return true, os.Rename(tmp.Name(), file)
}

// unpack extracts a downloaded asset into dest, replacing what is there.
func unpack(asset Asset, file, dest string) (summary string, err error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	if err := os.RemoveAll(dest); err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			os.RemoveAll(dest) // do not leave a partial tree behind
		}
	}()

	if IsAEA(data) {
		if len(asset.ArchiveDecryptionKey) == 0 {
			return "", errors.New("archive is encrypted and the listing has no key for it")
		}
		if data, err = DecryptAEA(data, asset.ArchiveDecryptionKey); err != nil {
			return "", err
		}
	}
	switch {
	case IsAAR(data):
		res, err := ExtractAAR(data, dest)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%d files, %d verified by SHA-256", res.Files, res.Verified), nil
	case bytes.HasPrefix(data, []byte("PK")):
		n, err := extractZip(data, dest)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%d files", n), nil
	}
	return "", errors.New("unrecognised archive format")
}

func extractZip(data []byte, dest string) (files int, err error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return 0, err
	}
	for _, zf := range zr.File {
		if !filepath.IsLocal(filepath.FromSlash(zf.Name)) {
			return 0, fmt.Errorf("zip: unsafe path %q", zf.Name)
		}
		target := filepath.Join(dest, filepath.FromSlash(zf.Name))
		mode := zf.Mode()
		switch {
		case mode.IsDir():
			if err := os.MkdirAll(target, 0o755); err != nil {
				return 0, err
			}
			continue
		case !mode.IsRegular():
			return 0, fmt.Errorf("zip: unsupported entry %q", zf.Name)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return 0, err
		}
		if err := extractZipFile(zf, target); err != nil {
			return 0, fmt.Errorf("zip: %s: %w", zf.Name, err)
		}
		files++
	}
	return files, nil
}

func extractZipFile(zf *zip.File, target string) error {
	src, err := zf.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	// The reader checks the CRC and fails if the entry is longer than declared.
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		return err
	}
	return dst.Close()
}
