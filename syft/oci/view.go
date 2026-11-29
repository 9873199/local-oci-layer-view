// Package oci reads local OCI image layouts without starting a container,
// contacting a registry, or extracting tar members onto the host filesystem.
//
// The central abstraction is a View: an ordered application of image layers
// in the virtual image namespace. Whiteouts, opaque directories, file/directory
// type changes, links, and duplicate tar members are resolved before callers
// see any path. Every final and historical path carries a serializable
// provenance record tied to the selected manifest, layer digest, layer member,
// and content digest.
package oci

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/anchore/stereoscope/pkg/image"
	"github.com/anchore/syft/syft/file"
)

const (
	// StatusVisible indicates a path is present in the final root filesystem.
	StatusVisible = "visible"
	// StatusHistorical indicates a path was supplied by a layer but is hidden
	// by a later layer or by a whiteout/opaque marker.
	StatusHistorical = "historical"
	// StatusUnresolvedLink indicates a visible link whose target could not be
	// resolved entirely within the image.
	StatusUnresolvedLink = "unresolved-link"
)

// Delete reasons recorded in Deletion records.
const (
	DeletedByWhiteout          = "whiteout"
	DeletedByOpaque            = "opaque"
	DeletedByFileReplacement   = "replaced-by-file"
	DeletedByDirectoryReplace  = "replaced-by-directory"
	DeletedByDuplicate         = "duplicate-member"
	DeletedByImplicitDirectory = "implicit-directory"
)

var (
	// ErrPathNotFound means the requested path is not visible in the final
	// image view.
	ErrPathNotFound = errors.New("path not found in final OCI image view")

	// ErrUnresolvedLink means the path exists but points outside the final
	// view, forms a cycle, or is otherwise not resolvable in image space.
	ErrUnresolvedLink = errors.New("unresolved link in OCI image view")
)

// Platform is the image platform selected from an OCI layout.
type Platform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Variant      string `json:"variant,omitempty"`
}

func (p Platform) String() string {
	parts := make([]string, 0, 3)
	if p.OS != "" {
		parts = append(parts, p.OS)
	}
	if p.Architecture != "" {
		parts = append(parts, p.Architecture)
	}
	if p.Variant != "" {
		parts = append(parts, p.Variant)
	}
	return strings.Join(parts, "/")
}

// Layer describes one manifest layer and whether it was applied successfully.
type Layer struct {
	Index     int    `json:"index"`
	Digest    string `json:"digest"`
	DiffID    string `json:"diffID,omitempty"`
	MediaType string `json:"mediaType"`
	Size      int64  `json:"size"`
	Status    string `json:"status"`
	Error     string `json:"error,omitempty"`
}

// File is a path record in the virtual image namespace. Files contains the
// final visible paths; History contains every materialized layer member,
// including ones later hidden or replaced.
type File struct {
	Path          string    `json:"path"`
	Type          string    `json:"type"`
	Mode          int64     `json:"mode,omitempty"`
	Size          int64     `json:"size,omitempty"`
	UserID        int       `json:"userID,omitempty"`
	GroupID       int       `json:"groupID,omitempty"`
	LinkTarget    string    `json:"linkTarget,omitempty"`
	ResolvedPath  string    `json:"resolvedPath,omitempty"`
	ImageDigest   string    `json:"imageDigest,omitempty"`
	LayerDigest   string    `json:"layerDigest,omitempty"`
	LayerIndex    int       `json:"layerIndex"`
	LayerPath     string    `json:"layerPath,omitempty"`
	RawTarPath    string    `json:"rawTarPath,omitempty"`
	ContentDigest string    `json:"contentDigest,omitempty"`
	Status        string    `json:"status,omitempty"`
	Synthetic     bool      `json:"synthetic,omitempty"`
	Visible       bool      `json:"visible"`
	DeletedBy     *Deletion `json:"deletedBy,omitempty"`

	entry *layerEntry
}

// Deletion records why a previously visible path is no longer visible.
type Deletion struct {
	Path               string `json:"path"`
	Reason             string `json:"reason"`
	LayerIndex         int    `json:"layerIndex"`
	LayerDigest        string `json:"layerDigest,omitempty"`
	LayerPath          string `json:"layerPath,omitempty"`
	MarkerPath         string `json:"markerPath,omitempty"`
	DeletedLayerIndex  int    `json:"deletedLayerIndex"`
	DeletedLayerDigest string `json:"deletedLayerDigest,omitempty"`
	DeletedLayerPath   string `json:"deletedLayerPath,omitempty"`
}

// View is both a serializable layer view and a readable virtual filesystem.
// Unexported fields hold the temporary, decompressed layer streams and are not
// part of the JSON representation.
type View struct {
	LayoutPath     string            `json:"layoutPath,omitempty"`
	IndexDigest    string            `json:"indexDigest,omitempty"`
	ImageDigest    string            `json:"imageDigest"`
	ManifestDigest string            `json:"manifestDigest"`
	ConfigDigest   string            `json:"configDigest,omitempty"`
	MediaType      string            `json:"mediaType,omitempty"`
	Platform       Platform          `json:"platform"`
	Tags           []string          `json:"tags,omitempty"`
	RepoDigests    []string          `json:"repoDigests,omitempty"`
	Size           int64             `json:"imageSize,omitempty"`
	Layers         []Layer           `json:"layers"`
	Files          []*File           `json:"files"`
	Deletions      []*Deletion       `json:"deletions,omitempty"`
	History        []*File           `json:"history,omitempty"`
	Errors         []string          `json:"errors,omitempty"`
	Incomplete     bool              `json:"incomplete,omitempty"`
	RawManifest    []byte            `json:"manifest,omitempty"`
	RawConfig      []byte            `json:"config,omitempty"`
	Labels         map[string]string `json:"labels,omitempty"`

	mu        sync.RWMutex
	layers    []*layerData
	visible   map[string]*File
	tempDirs  []string
	closeOnce sync.Once
	closeErr  error
}

// Option configures an OCI layout read.
type Option func(*options)

type options struct {
	platform       *image.Platform
	platformString string
}

// WithPlatform selects a platform-specific manifest from a multi-platform OCI
// index. The platform is also validated against the selected image config.
func WithPlatform(platform *image.Platform) Option {
	return func(o *options) {
		o.platform = platform
	}
}

// WithPlatformString selects a platform using the "os/arch[/variant]" form.
func WithPlatformString(platform string) Option {
	return func(o *options) {
		o.platformString = platform
	}
}

// WithOSArch selects a platform from explicit components.
func WithOSArch(osName, architecture, variant string) Option {
	return func(o *options) {
		o.platform = &image.Platform{
			OS:           osName,
			Architecture: architecture,
			Variant:      variant,
		}
	}
}

// Open reads the local OCI layout at layoutPath and returns a readable view of
// the selected platform's final root filesystem. On a layer error the returned
// view is complete through the last successfully applied layer and the caller
// should still Close it before inspecting the partial history.
func Open(layoutPath string, opts ...Option) (*View, error) {
	return read(context.Background(), layoutPath, opts...)
}

// OpenContext is Open with caller-supplied cancellation.
func OpenContext(ctx context.Context, layoutPath string, opts ...Option) (*View, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return read(ctx, layoutPath, opts...)
}

// Read is an alias for Open.
func Read(layoutPath string, opts ...Option) (*View, error) {
	return Open(layoutPath, opts...)
}

// Load is an alias for Open.
func Load(layoutPath string, opts ...Option) (*View, error) {
	return Open(layoutPath, opts...)
}

// OpenLayout is an alias for Open.
func OpenLayout(layoutPath string, opts ...Option) (*View, error) {
	return Open(layoutPath, opts...)
}

// ReadLayout is an alias for Open.
func ReadLayout(layoutPath string, opts ...Option) (*View, error) {
	return Open(layoutPath, opts...)
}

// New is an alias for Open.
func New(layoutPath string, opts ...Option) (*View, error) {
	return Open(layoutPath, opts...)
}

func read(ctx context.Context, layoutPath string, opts ...Option) (*View, error) {
	var cfg options
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.platformString != "" {
		platform, err := image.NewPlatform(cfg.platformString)
		if err != nil {
			return nil, err
		}
		cfg.platform = platform
	}

	view, err := loadLayout(ctx, layoutPath, cfg.platform)
	if err != nil {
		return view, err
	}
	return view, nil
}

// File returns the final visible record for path. Links are not followed here;
// use Resolve when content provenance is needed.
func (v *View) File(reference string) (*File, bool) {
	if v == nil {
		return nil, false
	}
	p, ok := normalizeVirtualPath(reference)
	if !ok {
		return nil, false
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	f, ok := v.visible[p]
	if !ok {
		return nil, false
	}
	return cloneFile(f), true
}

// Lookup is an alias for File.
func (v *View) Lookup(reference string) (*File, bool) {
	return v.File(reference)
}

// Resolve follows symbolic and hard links in the final view and returns the
// target file record. It never consults the host filesystem.
func (v *View) Resolve(reference string) (*File, error) {
	if v == nil {
		return nil, ErrPathNotFound
	}
	p, ok := normalizeVirtualPath(reference)
	if !ok {
		return nil, ErrPathNotFound
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	f, err := v.resolveLocked(p, 0)
	if err != nil {
		if original, ok := v.visible[p]; ok && isLinkType(original.Type) {
			return nil, fmt.Errorf("%w: %s: %v", ErrUnresolvedLink, p, err)
		}
		return nil, err
	}
	return cloneFile(f), nil
}

// VisiblePaths returns all visible paths except the implicit root.
func (v *View) VisiblePaths() []string {
	if v == nil {
		return nil
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	paths := make([]string, 0, len(v.visible))
	for p := range v.visible {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	return paths
}

// HistoricalPaths returns paths that appeared in at least one layer but are
// not part of the final view.
func (v *View) HistoricalPaths() []string {
	if v == nil {
		return nil
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	seen := make(map[string]bool)
	var paths []string
	for _, f := range v.History {
		if f == nil || f.Visible || f.Synthetic || seen[f.Path] {
			continue
		}
		seen[f.Path] = true
		paths = append(paths, f.Path)
	}
	sort.Strings(paths)
	return paths
}

// Resolver returns a file.Resolver over this same final view.
func (v *View) Resolver(opts ...ResolverOption) *Resolver {
	return NewResolver(v, opts...)
}

// FinalResolver returns a resolver over only the final visible filesystem.
func (v *View) FinalResolver() *Resolver {
	return NewResolver(v)
}

// HistoricalResolver returns a resolver over only paths that appeared in a
// layer but are not visible in the final filesystem.
func (v *View) HistoricalResolver() *Resolver {
	return NewResolver(v, WithHistoricalOnly())
}

// DeletionsFor returns every deletion record for exactly the given path.
func (v *View) DeletionsFor(reference string) []*Deletion {
	if v == nil {
		return nil
	}
	p, ok := normalizeVirtualPath(reference)
	if !ok {
		return nil
	}
	var result []*Deletion
	for _, d := range v.Deletions {
		if d != nil && d.Path == p {
			copyD := *d
			result = append(result, &copyD)
		}
	}
	return result
}

// Provenance returns the serializable source record for a final visible path.
func (v *View) Provenance(reference string) (file.Provenance, bool) {
	record, ok := v.File(reference)
	if !ok {
		return file.Provenance{}, false
	}
	return record.Provenance(), true
}

// Open returns the contents of the final visible file at path, following links
// inside the virtual image. The returned reader owns a separate descriptor and
// is not affected by concurrent scans.
func (v *View) Open(reference string) (io.ReadCloser, error) {
	if v == nil {
		return nil, ErrPathNotFound
	}
	p, ok := normalizeVirtualPath(reference)
	if !ok {
		return nil, ErrPathNotFound
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	f, err := v.resolveLocked(p, 0)
	if err != nil {
		if original, ok := v.visible[p]; ok && isLinkType(original.Type) {
			return nil, fmt.Errorf("%w: %s: %v", ErrUnresolvedLink, p, err)
		}
		return nil, err
	}
	return v.openLocked(f)
}

// ReadFile reads the complete contents of a final visible file.
func (v *View) ReadFile(reference string) ([]byte, error) {
	reader, err := v.Open(reference)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}

// Close releases any decompressed layer storage owned by this view.
func (v *View) Close() error {
	if v == nil {
		return nil
	}
	v.closeOnce.Do(func() {
		var errs []error
		for _, dir := range v.tempDirs {
			if err := os.RemoveAll(dir); err != nil {
				errs = append(errs, err)
			}
		}
		v.closeErr = errors.Join(errs...)
	})
	return v.closeErr
}

func (v *View) openLocked(f *File) (io.ReadCloser, error) {
	if f == nil || f.entry == nil {
		return nil, ErrPathNotFound
	}
	if f.Type == "directory" {
		return nil, fmt.Errorf("cannot read directory %q", f.Path)
	}
	if f.Status == StatusUnresolvedLink && f.ResolvedPath == "" {
		return nil, fmt.Errorf("%w: %s", ErrUnresolvedLink, f.Path)
	}
	layer := v.layers[f.entry.layerIndex]
	if layer == nil || layer.tarPath == "" {
		return nil, fmt.Errorf("layer %d is not readable", f.entry.layerIndex)
	}
	return openLayerEntry(layer.tarPath, f.entry)
}

func cloneFile(f *File) *File {
	if f == nil {
		return nil
	}
	copyF := *f
	if f.DeletedBy != nil {
		d := *f.DeletedBy
		copyF.DeletedBy = &d
	}
	return &copyF
}

// Provenance converts a file record to the public Syft provenance annotation
// shape. It never contains a host path.
func (f *File) Provenance() file.Provenance {
	if f == nil {
		return file.Provenance{}
	}
	status := f.Status
	if status == "" {
		if f.Visible {
			status = StatusVisible
		} else {
			status = StatusHistorical
		}
	}
	deletion := ""
	if f.DeletedBy != nil {
		deletion = f.DeletedBy.Reason
	}
	return file.Provenance{
		ImageDigest:   f.ImageDigest,
		LayerDigest:   f.LayerDigest,
		LayerIndex:    f.LayerIndex,
		LayerPath:     f.LayerPath,
		ContentDigest: f.ContentDigest,
		Status:        status,
		Historical:    !f.Visible,
		Deletion:      deletion,
		LinkTarget:    f.LinkTarget,
	}
}

func (v *View) resolveLocked(reference string, depth int) (*File, error) {
	if depth > maxLinkDepth {
		return nil, fmt.Errorf("%w: link depth exceeded at %q", ErrUnresolvedLink, reference)
	}
	current := reference
	components := strings.Split(strings.TrimPrefix(current, "/"), "/")
	walked := ""
	for idx, component := range components {
		if component == "" || component == "." {
			continue
		}
		if walked == "" {
			walked = "/" + component
		} else {
			walked = path.Join(walked, component)
		}
		entry, ok := v.visible[walked]
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrPathNotFound, walked)
		}
		if !isLinkType(entry.Type) {
			continue
		}
		target, err := v.linkTargetLocked(entry)
		if err != nil {
			return nil, err
		}
		remaining := strings.Join(components[idx+1:], "/")
		next := target
		if remaining != "" {
			next = path.Join(target, remaining)
		}
		return v.resolveLocked(next, depth+1)
	}
	entry, ok := v.visible[current]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrPathNotFound, current)
	}
	if isLinkType(entry.Type) {
		target, err := v.linkTargetLocked(entry)
		if err != nil {
			return nil, err
		}
		return v.resolveLocked(target, depth+1)
	}
	return entry, nil
}

func (v *View) linkTargetLocked(f *File) (string, error) {
	if f == nil || f.LinkTarget == "" {
		return "", fmt.Errorf("%w: empty link target at %s", ErrUnresolvedLink, f.Path)
	}
	var target string
	switch f.Type {
	case "symlink":
		if strings.HasPrefix(f.LinkTarget, "/") {
			target = f.LinkTarget
		} else {
			target = path.Join(path.Dir(f.Path), f.LinkTarget)
		}
	case "hardlink":
		target = f.LinkTarget
	default:
		return "", fmt.Errorf("not a link: %s", f.Path)
	}
	p, ok := normalizeVirtualPath(target)
	if !ok {
		return "", fmt.Errorf("%w: invalid target %q at %s", ErrUnresolvedLink, f.LinkTarget, f.Path)
	}
	return p, nil
}

func isLinkType(t string) bool {
	return t == "symlink" || t == "hardlink"
}
