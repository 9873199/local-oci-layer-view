package oci

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"

	stereoscopeFile "github.com/anchore/stereoscope/pkg/file"
	"github.com/bmatcuk/doublestar/v4"

	"github.com/anchore/syft/syft/file"
)

// Resolver implements file.Resolver over a View. In final mode it exposes only
// the visible root filesystem. In history mode it exposes every layer member
// (annotated as historical when no longer visible), which is what the
// all-layers and deep-squashed scopes need.
type Resolver struct {
	view           *View
	history        bool
	historicalOnly bool
}

var _ file.Resolver = (*Resolver)(nil)

// NewResolver returns a resolver over the final visible view. Pass
// WithHistoryResolver to expose all layer occurrences as well.
func NewResolver(view *View, opts ...ResolverOption) *Resolver {
	r := &Resolver{view: view}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	return r
}

// ResolverOption configures a View resolver.
type ResolverOption func(*Resolver)

// WithHistoryResolver makes the resolver return historical layer members in
// addition to final visible paths.
func WithHistoryResolver() ResolverOption {
	return func(r *Resolver) {
		r.history = true
	}
}

// WithHistoricalOnly returns only layer members that are no longer visible in
// the final view. It is useful for presenting removed packages separately from
// runnable image components.
func WithHistoricalOnly() ResolverOption {
	return func(r *Resolver) {
		r.history = true
		r.historicalOnly = true
	}
}

// HasPath indicates whether the path exists in the selected resolver view.
func (r *Resolver) HasPath(reference string) bool {
	if r == nil || r.view == nil {
		return false
	}
	p, ok := normalizeVirtualPath(reference)
	if !ok {
		return false
	}
	if p == "/" {
		return true
	}
	if _, ok := r.view.File(p); ok {
		return true
	}
	if !r.history {
		return false
	}
	for _, record := range r.view.History {
		if record.Path == p && (!r.historicalOnly || !record.Visible) {
			return true
		}
	}
	return false
}

// FilesByPath returns locations for the given paths. Directories are omitted
// in accordance with the file.Resolver contract.
func (r *Resolver) FilesByPath(paths ...string) ([]file.Location, error) {
	if r == nil || r.view == nil {
		return nil, nil
	}
	var result []file.Location
	seen := make(map[string]bool)
	for _, requested := range paths {
		normalized, ok := normalizeVirtualPath(requested)
		if !ok {
			continue
		}
		candidates := r.candidatesForPath(normalized)
		for _, candidate := range candidates {
			if candidate.file.Type == "directory" {
				continue
			}
			location := r.locationFor(candidate.file, requested, true)
			key := locationKey(location)
			if seen[key] {
				continue
			}
			seen[key] = true
			result = append(result, location)
		}
	}
	return result, nil
}

// FilesByGlob returns locations for files matching any of the patterns.
func (r *Resolver) FilesByGlob(patterns ...string) ([]file.Location, error) {
	if r == nil || r.view == nil {
		return nil, nil
	}
	var result []file.Location
	seen := make(map[string]bool)
	for _, pattern := range patterns {
		pattern = strings.TrimPrefix(pattern, "oci-dir:")
		for _, candidate := range r.candidates() {
			if candidate.file.Type == "directory" {
				continue
			}
			if !matchGlob(pattern, candidate.file.Path) {
				continue
			}
			location := r.locationFor(candidate.file, candidate.file.Path, true)
			key := locationKey(location)
			if seen[key] {
				continue
			}
			seen[key] = true
			result = append(result, location)
		}
	}
	return result, nil
}

// RelativeFileByPath looks up path relative to the same final/history view.
func (r *Resolver) RelativeFileByPath(_ file.Location, p string) *file.Location {
	locations, err := r.FilesByPath(p)
	if err != nil || len(locations) == 0 {
		return nil
	}
	return &locations[0]
}

// FileContentsByLocation opens the exact layer member described by the
// location. Historical locations remain readable even when the path has been
// hidden in the final view.
func (r *Resolver) FileContentsByLocation(location file.Location) (io.ReadCloser, error) {
	record := r.recordForLocation(location)
	if record == nil {
		return nil, fmt.Errorf("%w: %s", ErrPathNotFound, location.RealPath)
	}
	if record.Type == "directory" {
		return nil, fmt.Errorf("cannot read directory %q", record.Path)
	}
	if record.Type == "symlink" || record.Type == "hardlink" {
		target, err := r.view.Resolve(record.Path)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrUnresolvedLink, record.Path, err)
		}
		record = target
	}
	if record.entry == nil {
		return nil, fmt.Errorf("%w: %s", ErrPathNotFound, record.Path)
	}
	layer := r.view.layers[record.LayerIndex]
	if layer == nil {
		return nil, fmt.Errorf("layer %d is not readable", record.LayerIndex)
	}
	return openLayerEntry(layer.tarPath, record.entry)
}

// FileMetadataByLocation returns tar-header metadata for the location.
func (r *Resolver) FileMetadataByLocation(location file.Location) (file.Metadata, error) {
	record := r.recordForLocation(location)
	if record == nil {
		return file.Metadata{}, fmt.Errorf("location: %+v : %w", location, os.ErrNotExist)
	}
	mimeType := ""
	if record.Type == "regular" {
		reader, err := r.FileContentsByLocation(location)
		if err == nil {
			mimeType = stereoscopeFile.MIMEType(reader)
			_ = reader.Close()
		}
	}
	return file.Metadata{
		FileInfo: stereoscopeFile.ManualInfo{
			NameValue: path.Base(record.Path),
			SizeValue: record.Size,
			ModeValue: fileMode(record),
		},
		Path:            record.Path,
		LinkDestination: record.LinkTarget,
		UserID:          record.UserID,
		GroupID:         record.GroupID,
		Type:            stereoscopeType(record.Type),
		MIMEType:        mimeType,
	}, nil
}

// FilesByMIMEType classifies visible/history files by content.
func (r *Resolver) FilesByMIMEType(types ...string) ([]file.Location, error) {
	wanted := make(map[string]bool, len(types))
	for _, t := range types {
		wanted[strings.ToLower(t)] = true
	}
	var result []file.Location
	for _, candidate := range r.candidates() {
		if candidate.file.Type == "directory" {
			continue
		}
		location := r.locationFor(candidate.file, candidate.file.Path, true)
		reader, err := r.FileContentsByLocation(location)
		if err != nil {
			continue
		}
		mimeType := strings.ToLower(stereoscopeFile.MIMEType(reader))
		_ = reader.Close()
		if wanted[mimeType] {
			result = append(result, location)
		}
	}
	return result, nil
}

// AllLocations streams every record in the selected view, including
// directories and unresolved links, without following links.
func (r *Resolver) AllLocations(ctx context.Context) <-chan file.Location {
	results := make(chan file.Location)
	go func() {
		defer close(results)
		if r == nil || r.view == nil {
			return
		}
		for _, candidate := range r.candidates() {
			select {
			case <-ctx.Done():
				return
			case results <- r.locationFor(candidate.file, candidate.file.Path, false):
			}
		}
	}()
	return results
}

type candidate struct {
	file *File
}

func (r *Resolver) candidates() []candidate {
	if !r.history {
		result := make([]candidate, 0, len(r.view.Files))
		for _, record := range r.view.Files {
			result = append(result, candidate{file: record})
		}
		return result
	}
	result := make([]candidate, 0, len(r.view.History))
	for _, record := range r.view.History {
		if r.historicalOnly && record.Visible {
			continue
		}
		result = append(result, candidate{file: record})
	}
	return result
}

func (r *Resolver) candidatesForPath(p string) []candidate {
	if !r.history {
		if record, ok := r.view.File(p); ok {
			return []candidate{{file: record}}
		}
		return nil
	}
	var result []candidate
	for _, record := range r.view.History {
		if record.Path == p && (!r.historicalOnly || !record.Visible) {
			result = append(result, candidate{file: record})
		}
	}
	return result
}

func (r *Resolver) locationFor(record *File, accessPath string, followLinks bool) file.Location {
	if record == nil {
		return file.NewLocation(accessPath)
	}
	actual := record
	status := record.Status
	historical := !record.Visible
	if followLinks && !historical && isLinkType(record.Type) {
		target, err := r.view.Resolve(record.Path)
		if err == nil && target != nil {
			actual = target
			status = StatusVisible
		} else {
			status = StatusUnresolvedLink
		}
	}
	coordinates := file.Coordinates{
		RealPath:     actual.Path,
		FileSystemID: actual.LayerDigest,
	}
	location := file.NewVirtualLocationFromCoordinates(coordinates, accessPath)
	for key, value := range provenanceAnnotations(actual, status, historical) {
		location.Annotations[key] = value
	}
	if actual != record && record.Path != "" {
		location.Annotations[file.ProvenanceLinkTargetAnnotation] = actual.Path
	}
	return location
}

func provenanceAnnotations(record *File, status string, historical bool) map[string]string {
	if record == nil {
		return nil
	}
	reason := ""
	if record.DeletedBy != nil {
		reason = record.DeletedBy.Reason
	}
	result := map[string]string{
		file.ProvenanceImageDigestAnnotation: record.ImageDigest,
		file.ProvenanceLayerDigestAnnotation: record.LayerDigest,
		file.ProvenanceLayerIndexAnnotation:  strconv.Itoa(record.LayerIndex),
		file.ProvenanceLayerPathAnnotation:   record.LayerPath,
		file.ProvenanceStatusAnnotation:      status,
	}
	if record.ContentDigest != "" {
		result[file.ProvenanceContentDigestAnnotation] = record.ContentDigest
	}
	if record.LinkTarget != "" {
		result[file.ProvenanceLinkTargetAnnotation] = record.LinkTarget
	}
	if historical {
		result[file.ProvenanceHistoricalAnnotation] = "true"
		result[file.VisibleAnnotationKey] = file.HiddenAnnotation
	} else {
		result[file.VisibleAnnotationKey] = file.VisibleAnnotation
	}
	if reason != "" {
		result[file.ProvenanceDeletionReasonAnnotation] = reason
	}
	return result
}

func (r *Resolver) recordForLocation(location file.Location) *File {
	if r == nil || r.view == nil {
		return nil
	}
	if !r.history {
		if location.FileSystemID == "" {
			record, _ := r.view.File(location.RealPath)
			return record
		}
		if record, ok := r.view.File(location.RealPath); ok && record.LayerDigest == location.FileSystemID {
			return record
		}
		for _, record := range r.view.Files {
			if record.LayerDigest == location.FileSystemID && record.LayerPath == location.RealPath {
				return record
			}
		}
		return nil
	}
	for _, record := range r.view.History {
		if record.LayerDigest != location.FileSystemID {
			continue
		}
		if record.Path == location.RealPath || record.LayerPath == location.RealPath {
			return record
		}
	}
	return nil
}

func locationKey(location file.Location) string {
	return location.FileSystemID + "\x00" + location.RealPath + "\x00" + location.AccessPath
}

func matchGlob(pattern, candidate string) bool {
	pattern = strings.TrimPrefix(pattern, "/")
	candidate = strings.TrimPrefix(candidate, "/")
	if pattern == "" {
		return false
	}
	matched, err := doublestar.Match(pattern, candidate)
	if err != nil {
		return false
	}
	if matched {
		return true
	}
	// A few catalogers use an unanchored basename pattern. Preserve that
	// convenience without ever consulting the host filesystem.
	if !strings.Contains(pattern, "/") {
		matched, _ = doublestar.Match(pattern, path.Base(candidate))
	}
	return matched
}

func stereoscopeType(kind string) stereoscopeFile.Type {
	switch kind {
	case "directory":
		return stereoscopeFile.TypeDirectory
	case "symlink":
		return stereoscopeFile.TypeSymLink
	case "hardlink":
		return stereoscopeFile.TypeHardLink
	case "character-device":
		return stereoscopeFile.TypeCharacterDevice
	case "block-device":
		return stereoscopeFile.TypeBlockDevice
	case "fifo":
		return stereoscopeFile.TypeFIFO
	case "regular":
		return stereoscopeFile.TypeRegular
	default:
		return stereoscopeFile.TypeIrregular
	}
}

func fileMode(record *File) os.FileMode {
	mode := os.FileMode(record.Mode)
	switch record.Type {
	case "directory":
		mode |= os.ModeDir
	case "symlink":
		mode |= os.ModeSymlink
	}
	return mode
}

// SortedPaths returns the candidate paths in lexical order. It is useful for
// deterministic regression assertions and CLI display.
func (r *Resolver) SortedPaths() []string {
	if r == nil || r.view == nil {
		return nil
	}
	seen := make(map[string]bool)
	var result []string
	for _, candidate := range r.candidates() {
		if seen[candidate.file.Path] {
			continue
		}
		seen[candidate.file.Path] = true
		result = append(result, candidate.file.Path)
	}
	sort.Strings(result)
	return result
}
