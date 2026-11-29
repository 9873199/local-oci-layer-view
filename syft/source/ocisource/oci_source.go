// Package ocisource implements Syft's local OCI directory source with a
// layer-aware virtual filesystem. It deliberately handles only layouts on
// disk; registries and container daemons remain with the other providers.
package ocisource

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/distribution/reference"

	"github.com/anchore/stereoscope/pkg/image"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/internal/fileresolver"
	"github.com/anchore/syft/syft/oci"
	"github.com/anchore/syft/syft/source"
	sourceinternal "github.com/anchore/syft/syft/source/internal"
)

var (
	_ LayerViewSource             = (*ociSource)(nil)
	_ source.PathExcluder         = (*ociSource)(nil)
	_ source.OCILayerViewProvider = (*ociSource)(nil)
	_ source.LayerViewProvider    = (*ociSource)(nil)
)

// LayerViewSource is an OCI source whose resolver and public view are backed
// by the same in-memory layer application.
type LayerViewSource interface {
	source.Source
	OCILayerView() *oci.View
	LayerView() *oci.View
	HistoricalResolver() (file.Resolver, error)
}

// Config controls a local OCI directory source.
type Config struct {
	Path      string
	Reference string
	Platform  *image.Platform
	Exclude   source.ExcludeConfig
	Alias     source.Alias
}

type ociSource struct {
	id       artifact.ID
	config   Config
	view     *oci.View
	metadata source.ImageMetadata
}

// NewSourceProvider returns a provider for local OCI directory layouts. It
// returns a wrapped fs.ErrNotExist for inputs that are not OCI layouts so the
// regular source-provider chain can continue.
func NewSourceProvider(path string, platform *image.Platform, exclude source.ExcludeConfig, alias source.Alias) source.Provider {
	return &ociSourceProvider{
		path:     path,
		platform: platform,
		exclude:  exclude,
		alias:    alias,
	}
}

type ociSourceProvider struct {
	path     string
	platform *image.Platform
	exclude  source.ExcludeConfig
	alias    source.Alias
}

func (p *ociSourceProvider) Name() string {
	return string(image.OciDirectorySource)
}

func (p *ociSourceProvider) Provide(ctx context.Context) (source.Source, error) {
	layoutPath := strings.TrimPrefix(p.path, "oci-dir:")
	if _, err := os.Stat(filepath.Join(layoutPath, "oci-layout")); err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("not an OCI layout: %w", os.ErrNotExist)
		}
		return nil, err
	}
	view, err := oci.OpenContext(ctx, layoutPath, oci.WithPlatform(p.platform))
	if err != nil {
		if view != nil {
			_ = view.Close()
		}
		return nil, err
	}
	return New(view, Config{
		Path:      layoutPath,
		Reference: p.path,
		Platform:  p.platform,
		Exclude:   p.exclude,
		Alias:     p.alias,
	}), nil
}

// New wraps an already-read OCI view as a Syft source.
func New(view *oci.View, cfg Config) source.Source {
	if view == nil {
		return nil
	}
	if cfg.Reference == "" {
		cfg.Reference = cfg.Path
	}
	if cfg.Reference == "" {
		cfg.Reference = view.LayoutPath
	}
	metadata := metadataFromView(view, cfg.Reference)
	return &ociSource{
		id:       sourceinternal.DeriveImageID(cfg.Alias, metadata),
		config:   cfg,
		view:     view,
		metadata: metadata,
	}
}

func (s *ociSource) ID() artifact.ID {
	return s.id
}

func (s *ociSource) Describe() source.Description {
	name, version, supplier := describeAlias(s.config.Alias, &s.metadata)
	return source.Description{
		ID:       string(s.id),
		Name:     name,
		Version:  version,
		Supplier: supplier,
		Metadata: s.metadata,
	}
}

func describeAlias(alias source.Alias, metadata *source.ImageMetadata) (string, string, string) {
	name := alias.Name
	version := alias.Version
	supplier := alias.Supplier

	ref, err := reference.Parse(metadata.UserInput)
	if err != nil {
		log.Debugf("unable to parse image ref: %s", metadata.UserInput)
	} else {
		if named, ok := ref.(reference.Named); ok && name == "" {
			name = named.Name()
		}
		if tagged, ok := ref.(reference.NamedTagged); ok && (version == "" || version == "latest") {
			version = tagged.Tag()
		}
		if digested, ok := ref.(reference.Digested); ok && (version == "" || version == "latest") {
			version = digested.Digest().String()
		}
	}
	if name == "" {
		name = metadata.UserInput
	}
	if version == "" || version == "latest" {
		version = metadata.ManifestDigest
	}
	return name, version, supplier
}

func (s *ociSource) FileResolver(scope source.Scope) (file.Resolver, error) {
	var resolver *oci.Resolver
	switch scope {
	case source.SquashedScope:
		resolver = oci.NewResolver(s.view)
	case source.AllLayersScope, source.DeepSquashedScope:
		resolver = oci.NewResolver(s.view, oci.WithHistoryResolver())
	default:
		return nil, fmt.Errorf("bad image scope provided: %+v", scope)
	}

	var result file.Resolver = resolver
	if len(s.config.Exclude.Paths) > 0 {
		result = fileresolver.NewExcludingDecorator(result, getImageExclusionFunction(s.config.Exclude.Paths))
	}
	return result, nil
}

// OCILayerView exposes the same final view used by FileResolver and all
// catalogers.
func (s *ociSource) OCILayerView() *oci.View {
	return s.view
}

// LayerView is an alias for OCILayerView.
func (s *ociSource) LayerView() *oci.View {
	return s.view
}

// HistoricalResolver exposes only members that are no longer in the final
// view. It is intended for reporting packages that existed in image history
// without mixing them into the runnable image component list.
func (s *ociSource) HistoricalResolver() (file.Resolver, error) {
	return oci.NewResolver(s.view, oci.WithHistoricalOnly()), nil
}

func (s *ociSource) ExcludedPaths() []string {
	return slices.Clone(s.config.Exclude.Paths)
}

func (s *ociSource) Close() error {
	return s.view.Close()
}

func metadataFromView(view *oci.View, reference string) source.ImageMetadata {
	layers := make([]source.LayerMetadata, len(view.Layers))
	var imageSize int64
	for idx, layer := range view.Layers {
		layers[idx] = source.LayerMetadata{
			MediaType: layer.MediaType,
			Digest:    layer.Digest,
			Size:      layer.Size,
		}
		imageSize += layer.Size
	}
	imageSize += int64(len(view.RawManifest)) + int64(len(view.RawConfig))
	return source.ImageMetadata{
		UserInput:      reference,
		ID:             view.ConfigDigest,
		ManifestDigest: view.ManifestDigest,
		MediaType:      view.MediaType,
		Tags:           slices.Clone(view.Tags),
		Size:           imageSize,
		Layers:         layers,
		RawManifest:    slices.Clone(view.RawManifest),
		RawConfig:      slices.Clone(view.RawConfig),
		RepoDigests:    slices.Clone(view.RepoDigests),
		Architecture:   view.Platform.Architecture,
		Variant:        view.Platform.Variant,
		OS:             view.Platform.OS,
		Labels:         view.Labels,
	}
}

func getImageExclusionFunction(exclusions []string) func(string) bool {
	if len(exclusions) == 0 {
		return nil
	}
	patterns := slices.Clone(exclusions)
	for _, exclusion := range exclusions {
		patterns = append(patterns, exclusion+"/**")
	}
	return func(candidate string) bool {
		for _, pattern := range patterns {
			if matched, err := doublestar.Match(pattern, candidate); err == nil && matched {
				return true
			}
		}
		return false
	}
}
