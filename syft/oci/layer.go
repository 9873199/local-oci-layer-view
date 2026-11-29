package oci

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/klauspost/compress/zstd"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

const maxLinkDepth = 255

type layerData struct {
	index   int
	digest  string
	tarPath string
	entries []*layerEntry
}

type layerEntry struct {
	layerIndex    int
	ordinal       int
	path          string
	rawPath       string
	kind          string
	mode          int64
	size          int64
	userID        int
	groupID       int
	linkName      string
	contentDigest string
	targetPath    string
	opaqueParent  string
}

//nolint:funlen
func indexLayer(ctx context.Context, view *View, index int, descriptor ocispec.Descriptor) (*layerData, error) {
	blob, err := blobPath(view.LayoutPath, descriptor.Digest)
	if err != nil {
		return nil, err
	}
	source, err := os.Open(blob)
	if err != nil {
		return nil, err
	}
	defer source.Close()

	compressedAlgorithm := descriptor.Digest.Algorithm()
	if !compressedAlgorithm.Available() {
		return nil, fmt.Errorf("unsupported digest algorithm %q", compressedAlgorithm)
	}
	compressedDigester := compressedAlgorithm.Digester()
	compressedReader := io.TeeReader(source, compressedDigester.Hash())

	reader := io.Reader(compressedReader)
	var closeReader func()
	closeReader = func() {}

	switch string(descriptor.MediaType) {
	case string(ocispec.MediaTypeImageLayerGzip),
		string(ocispec.MediaTypeImageLayerNonDistributableGzip),
		"application/vnd.docker.image.rootfs.diff.tar.gzip",
		"application/vnd.docker.image.rootfs.foreign.diff.tar.gzip":
		gzipReader, err := gzip.NewReader(compressedReader)
		if err != nil {
			return nil, err
		}
		reader = gzipReader
		closeReader = func() { _ = gzipReader.Close() }
	case string(ocispec.MediaTypeImageLayerZstd),
		string(ocispec.MediaTypeImageLayerNonDistributableZstd),
		"application/vnd.docker.image.rootfs.diff.tar.zstd",
		"application/vnd.docker.image.rootfs.diff.tar+zstd":
		zstdReader, err := zstd.NewReader(compressedReader)
		if err != nil {
			return nil, err
		}
		reader = zstdReader
		closeReader = zstdReader.Close
	case string(ocispec.MediaTypeImageLayer), string(ocispec.MediaTypeImageLayerNonDistributable),
		"application/vnd.docker.image.rootfs.diff.tar":
	default:
		return nil, fmt.Errorf("unsupported layer media type %q", descriptor.MediaType)
	}
	defer closeReader()

	tempDir, err := os.MkdirTemp("", "syft-oci-view-*")
	if err != nil {
		return nil, err
	}
	view.tempDirs = append(view.tempDirs, tempDir)
	tarPath := path.Join(tempDir, fmt.Sprintf("layer-%d.tar", index))
	tarFile, err := os.Create(tarPath)
	if err != nil {
		return nil, err
	}
	defer tarFile.Close()

	diffAlgorithm := digest.SHA256
	if expected, parseErr := digest.Parse(view.Layers[index].DiffID); parseErr == nil && expected.Algorithm().Available() {
		diffAlgorithm = expected.Algorithm()
	}
	diffDigester := diffAlgorithm.Digester()
	if _, err := copyWithContext(ctx, io.MultiWriter(tarFile, diffDigester.Hash()), reader); err != nil {
		return nil, fmt.Errorf("unable to decompress layer: %w", err)
	}
	if actual := compressedDigester.Digest(); actual != descriptor.Digest {
		return nil, fmt.Errorf("layer digest mismatch: expected %s, got %s", descriptor.Digest, actual)
	}
	actualDiffID := diffDigester.Digest().String()
	if index < len(view.Layers) && view.Layers[index].DiffID != "" && view.Layers[index].DiffID != actualDiffID {
		return nil, fmt.Errorf("layer diff ID mismatch: expected %s, got %s", view.Layers[index].DiffID, actualDiffID)
	}
	if index < len(view.Layers) {
		view.Layers[index].DiffID = actualDiffID
	}
	if _, err := tarFile.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}

	layer := &layerData{
		index:   index,
		digest:  descriptor.Digest.String(),
		tarPath: tarPath,
	}
	if err := indexTarEntries(ctx, layer, tarFile); err != nil {
		return nil, err
	}
	return layer, nil
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 128*1024)
	var written int64
	for {
		select {
		case <-ctx.Done():
			return written, ctx.Err()
		default:
		}
		n, readErr := src.Read(buf)
		if n > 0 {
			m, writeErr := dst.Write(buf[:n])
			written += int64(m)
			if writeErr != nil {
				return written, writeErr
			}
			if m != n {
				return written, io.ErrShortWrite
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return written, nil
			}
			return written, readErr
		}
	}
}

func indexTarEntries(ctx context.Context, layer *layerData, reader io.Reader) error {
	tarReader := tar.NewReader(reader)
	ordinal := 0
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		header, err := tarReader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("tar entry %d: %w", ordinal, err)
		}
		ordinal++

		normalized, ok := normalizeVirtualPath(header.Name)
		if !ok || normalized == "/" {
			continue
		}
		entry := &layerEntry{
			layerIndex: layer.index,
			ordinal:    ordinal,
			path:       normalized,
			rawPath:    header.Name,
			kind:       kindFromTarType(header.Typeflag),
			mode:       int64(header.Mode),
			size:       header.Size,
			userID:     header.Uid,
			groupID:    header.Gid,
			linkName:   header.Linkname,
		}
		switch {
		case path.Base(normalized) == ".wh..wh..opq":
			entry.kind = "opaque"
			entry.opaqueParent = path.Dir(normalized)
		case strings.HasPrefix(path.Base(normalized), ".wh.") && path.Base(normalized) != ".wh.":
			entry.kind = "whiteout"
			entry.targetPath = path.Join(path.Dir(normalized), strings.TrimPrefix(path.Base(normalized), ".wh."))
		case entry.kind == "regular":
			hash := sha256.New()
			n, err := copyWithContext(ctx, hash, tarReader)
			if err != nil {
				return fmt.Errorf("tar entry %q content: %w", header.Name, err)
			}
			entry.size = n
			entry.contentDigest = digest.NewDigestFromEncoded(digest.SHA256, hex.EncodeToString(hash.Sum(nil))).String()
		}
		layer.entries = append(layer.entries, entry)
	}
	return nil
}

func kindFromTarType(typeFlag byte) string {
	switch typeFlag {
	case tar.TypeDir:
		return "directory"
	case tar.TypeSymlink:
		return "symlink"
	case tar.TypeLink:
		return "hardlink"
	case tar.TypeChar:
		return "character-device"
	case tar.TypeBlock:
		return "block-device"
	case tar.TypeFifo:
		return "fifo"
	case tar.TypeReg, tar.TypeRegA, tar.TypeGNUSparse:
		return "regular"
	default:
		return "irregular"
	}
}

func applyLayer(view *View, layer *layerData) {
	// Opaque markers clear lower-layer children before any member of this layer
	// is applied. This makes the result independent of tar member ordering and,
	// importantly, means a later directory entry cannot resurrect a child that
	// was masked by an opaque directory below it.
	for _, entry := range layer.entries {
		if entry.kind != "opaque" {
			continue
		}
		removeVisiblePrefix(view, entry.opaqueParent, DeletedByOpaque, layer, entry, false)
	}

	for _, entry := range layer.entries {
		switch entry.kind {
		case "opaque":
			continue
		case "whiteout":
			removeVisiblePrefix(view, entry.targetPath, DeletedByWhiteout, layer, entry, true)
			continue
		}

		ensureParents(view, entry.path, layer, entry)
		existing, exists := view.visible[entry.path]
		if exists {
			if entry.kind == "directory" && existing.Type != "directory" {
				removeVisiblePath(view, entry.path, DeletedByDirectoryReplace, layer, entry)
			} else if entry.kind != "directory" && existing.Type == "directory" {
				removeVisiblePrefix(view, entry.path, DeletedByFileReplacement, layer, entry, true)
			} else {
				removeVisiblePath(view, entry.path, DeletedByDuplicate, layer, entry)
			}
		}

		record := fileFromLayerEntry(view, entry)
		view.visible[record.Path] = record
		view.History = append(view.History, record)
	}
}

func ensureParents(view *View, memberPath string, layer *layerData, cause *layerEntry) {
	parent := path.Dir(memberPath)
	if parent == "/" || parent == "." || parent == memberPath {
		return
	}
	var missing []string
	for current := parent; current != "/" && current != "."; current = path.Dir(current) {
		existing, ok := view.visible[current]
		if ok && existing.Type != "directory" {
			removeVisiblePath(view, current, DeletedByImplicitDirectory, layer, cause)
			missing = append(missing, current)
			continue
		}
		if !ok {
			missing = append(missing, current)
		}
	}
	for idx := len(missing) - 1; idx >= 0; idx-- {
		p := missing[idx]
		record := &File{
			Path:        p,
			Type:        "directory",
			Mode:        0o755,
			ImageDigest: view.ImageDigest,
			LayerDigest: layer.digest,
			LayerIndex:  layer.index,
			LayerPath:   p,
			Status:      StatusVisible,
			Synthetic:   true,
			Visible:     true,
		}
		view.visible[p] = record
	}
}

func fileFromLayerEntry(view *View, entry *layerEntry) *File {
	record := &File{
		Path:          entry.path,
		Type:          entry.kind,
		Mode:          entry.mode,
		Size:          entry.size,
		UserID:        entry.userID,
		GroupID:       entry.groupID,
		LinkTarget:    entry.linkName,
		ImageDigest:   view.ImageDigest,
		LayerDigest:   view.Layers[entry.layerIndex].Digest,
		LayerIndex:    entry.layerIndex,
		LayerPath:     entry.path,
		RawTarPath:    entry.rawPath,
		ContentDigest: entry.contentDigest,
		Status:        StatusVisible,
		Visible:       true,
		entry:         entry,
	}
	return record
}

func removeVisiblePrefix(view *View, prefix, reason string, layer *layerData, marker *layerEntry, includeSelf bool) {
	prefix = strings.TrimSuffix(prefix, "/")
	if prefix == "" {
		prefix = "/"
	}
	paths := make([]string, 0)
	for p := range view.visible {
		if p == prefix {
			if includeSelf {
				paths = append(paths, p)
			}
			continue
		}
		if prefix == "/" || strings.HasPrefix(p, prefix+"/") {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		removeVisiblePath(view, p, reason, layer, marker)
	}
}

func removeVisiblePath(view *View, target, reason string, layer *layerData, marker *layerEntry) {
	record, ok := view.visible[target]
	if !ok {
		return
	}
	delete(view.visible, target)
	record.Visible = false
	record.Status = StatusHistorical
	deletion := &Deletion{
		Path:               target,
		Reason:             reason,
		LayerIndex:         layer.index,
		LayerDigest:        layer.digest,
		DeletedLayerIndex:  record.LayerIndex,
		DeletedLayerDigest: record.LayerDigest,
		DeletedLayerPath:   record.LayerPath,
	}
	if marker != nil {
		deletion.LayerPath = marker.path
		deletion.MarkerPath = marker.path
	}
	record.DeletedBy = deletion
	view.Deletions = append(view.Deletions, deletion)
}

func finalizeView(view *View) {
	view.Files = view.Files[:0]
	for p, record := range view.visible {
		if p == "/" {
			continue
		}
		view.Files = append(view.Files, record)
	}
	sort.Slice(view.Files, func(i, j int) bool {
		return view.Files[i].Path < view.Files[j].Path
	})

	// Resolve links only after every layer has been applied. A link is still a
	// visible path when its target is missing; it is never treated as a
	// deletion or as evidence that an earlier package disappeared.
	for _, record := range view.Files {
		if !isLinkType(record.Type) {
			continue
		}
		target, err := view.resolveLocked(record.Path, 0)
		if err != nil {
			record.Status = StatusUnresolvedLink
			continue
		}
		record.ResolvedPath = target.Path
		record.Size = target.Size
		record.ContentDigest = target.ContentDigest
		record.Status = StatusVisible
	}

	sort.Slice(view.History, func(i, j int) bool {
		if view.History[i].LayerIndex == view.History[j].LayerIndex {
			if view.History[i].LayerPath == view.History[j].LayerPath &&
				view.History[i].entry != nil && view.History[j].entry != nil {
				return view.History[i].entry.ordinal < view.History[j].entry.ordinal
			}
			return view.History[i].LayerPath < view.History[j].LayerPath
		}
		return view.History[i].LayerIndex < view.History[j].LayerIndex
	})
	sort.SliceStable(view.Deletions, func(i, j int) bool {
		if view.Deletions[i].Path == view.Deletions[j].Path {
			return view.Deletions[i].LayerIndex < view.Deletions[j].LayerIndex
		}
		return view.Deletions[i].Path < view.Deletions[j].Path
	})
}

func normalizeVirtualPath(reference string) (string, bool) {
	if reference == "" || strings.ContainsRune(reference, 0) {
		return "", false
	}
	reference = strings.TrimPrefix(reference, "oci-dir:")
	// OCI tar paths are POSIX paths. A backslash is an ordinary filename
	// character; it is deliberately not converted to a host path separator.
	// Absolute names are rooted at the virtual image root and ".." is clamped
	// there: no member can name a path above "/" or address the host.
	cleaned := path.Clean("/" + strings.TrimPrefix(reference, "/"))
	if cleaned == "." {
		cleaned = "/"
	}
	if cleaned == "" || cleaned[0] != '/' {
		return "", false
	}
	return cleaned, true
}

func openLayerEntry(tarPath string, entry *layerEntry) (io.ReadCloser, error) {
	file, err := os.Open(tarPath)
	if err != nil {
		return nil, err
	}
	tarReader := tar.NewReader(file)
	for ordinal := 1; ordinal <= entry.ordinal; ordinal++ {
		header, err := tarReader.Next()
		if err != nil {
			_ = file.Close()
			if errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("layer member %q not found", entry.path)
			}
			return nil, err
		}
		if ordinal != entry.ordinal {
			continue
		}
		if normalized, ok := normalizeVirtualPath(header.Name); !ok || normalized != entry.path {
			_ = file.Close()
			return nil, fmt.Errorf("layer member ordinal changed at %q", header.Name)
		}
		return &tarEntryReader{reader: tarReader, closer: file}, nil
	}
	_ = file.Close()
	return nil, fmt.Errorf("layer member %q not found", entry.path)
}

type tarEntryReader struct {
	reader io.Reader
	closer io.Closer
}

func (r *tarEntryReader) Read(p []byte) (int, error) {
	return r.reader.Read(p)
}

func (r *tarEntryReader) Close() error {
	return r.closer.Close()
}
