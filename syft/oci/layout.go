package oci

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/anchore/stereoscope/pkg/image"
)

type layoutManifest struct {
	descriptor ocispec.Descriptor
	platform   Platform
}

//nolint:funlen
func loadLayout(ctx context.Context, layoutPath string, requested *image.Platform) (*View, error) {
	if layoutPath == "" {
		return nil, errors.New("empty OCI layout path")
	}
	layoutPath = strings.TrimPrefix(layoutPath, "oci-dir:")
	info, err := os.Stat(layoutPath)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("OCI layout path is not a directory: %s", layoutPath)
	}
	if _, err := os.Stat(filepath.Join(layoutPath, "oci-layout")); err != nil {
		return nil, fmt.Errorf("not an OCI layout: %w", err)
	}

	rawIndex, err := os.ReadFile(filepath.Join(layoutPath, "index.json"))
	if err != nil {
		return nil, fmt.Errorf("unable to read OCI index: %w", err)
	}
	var index ocispec.Index
	if err := json.Unmarshal(rawIndex, &index); err != nil {
		return nil, fmt.Errorf("unable to decode OCI index: %w", err)
	}
	if index.SchemaVersion != 2 {
		return nil, fmt.Errorf("unsupported OCI index schema version %d", index.SchemaVersion)
	}

	manifest, err := selectManifest(layoutPath, index, requested)
	if err != nil {
		return nil, err
	}

	rawManifest, err := readVerifiedBlob(layoutPath, manifest.descriptor)
	if err != nil {
		return nil, fmt.Errorf("unable to read selected manifest: %w", err)
	}
	var imageManifest ocispec.Manifest
	if err := json.Unmarshal(rawManifest, &imageManifest); err != nil {
		return nil, fmt.Errorf("unable to decode selected manifest: %w", err)
	}
	if imageManifest.SchemaVersion != 2 {
		return nil, fmt.Errorf("unsupported OCI manifest schema version %d", imageManifest.SchemaVersion)
	}

	rawConfig, err := readVerifiedBlob(layoutPath, imageManifest.Config)
	if err != nil {
		return nil, fmt.Errorf("unable to read image config: %w", err)
	}
	var config ocispec.Image
	if err := json.Unmarshal(rawConfig, &config); err != nil {
		return nil, fmt.Errorf("unable to decode image config: %w", err)
	}

	actualPlatform := Platform{
		OS:           config.OS,
		Architecture: config.Architecture,
		Variant:      config.Variant,
	}
	if actualPlatform.OS == "" {
		actualPlatform.OS = manifest.platform.OS
	}
	if actualPlatform.Architecture == "" {
		actualPlatform.Architecture = manifest.platform.Architecture
	}
	if actualPlatform.Variant == "" {
		actualPlatform.Variant = manifest.platform.Variant
	}
	if manifest.platform.OS != "" && config.OS != "" && manifest.platform.OS != config.OS {
		return nil, fmt.Errorf("manifest platform %s does not match image config platform %s", manifest.platform, actualPlatform)
	}
	if manifest.platform.Architecture != "" && config.Architecture != "" && manifest.platform.Architecture != config.Architecture {
		return nil, fmt.Errorf("manifest platform %s does not match image config platform %s", manifest.platform, actualPlatform)
	}
	if requested != nil && !platformMatches(actualPlatform, Platform{
		OS:           requested.OS,
		Architecture: requested.Architecture,
		Variant:      requested.Variant,
	}) {
		return nil, fmt.Errorf("image platform %s does not match requested platform %s", actualPlatform, requested.String())
	}

	indexDigest := digest.FromBytes(rawIndex).String()
	view := &View{
		LayoutPath:     layoutPath,
		IndexDigest:    indexDigest,
		ImageDigest:    manifest.descriptor.Digest.String(),
		ManifestDigest: manifest.descriptor.Digest.String(),
		ConfigDigest:   imageManifest.Config.Digest.String(),
		MediaType:      string(manifest.descriptor.MediaType),
		Platform:       actualPlatform,
		Files:          []*File{},
		History:        []*File{},
		Deletions:      []*Deletion{},
		RawManifest:    rawManifest,
		RawConfig:      rawConfig,
		Labels:         config.Config.Labels,
		visible:        make(map[string]*File),
	}
	view.Size = int64(len(rawManifest)) + int64(len(rawConfig))
	for _, layer := range imageManifest.Layers {
		view.Size += layer.Size
	}
	if tag := manifest.descriptor.Annotations["org.opencontainers.image.ref.name"]; tag != "" {
		view.Tags = []string{tag}
	}
	for idx, layerDesc := range imageManifest.Layers {
		layer := Layer{
			Index:     idx,
			Digest:    layerDesc.Digest.String(),
			MediaType: string(layerDesc.MediaType),
			Size:      layerDesc.Size,
			Status:    StatusVisible,
		}
		if idx < len(config.RootFS.DiffIDs) {
			layer.DiffID = config.RootFS.DiffIDs[idx].String()
		}
		view.Layers = append(view.Layers, layer)

		layerData, err := indexLayer(ctx, view, idx, layerDesc)
		if err != nil {
			wrapped := fmt.Errorf("layer %d (%s): %w", idx, layerDesc.Digest, err)
			view.Errors = append(view.Errors, wrapped.Error())
			view.Incomplete = true
			view.Layers[idx].Status = "corrupt"
			view.Layers[idx].Error = err.Error()
			finalizeView(view)
			return view, wrapped
		}
		view.layers = append(view.layers, layerData)
		applyLayer(view, layerData)
	}

	finalizeView(view)
	return view, nil
}

//nolint:funlen
func selectManifest(layoutPath string, index ocispec.Index, requested *image.Platform) (layoutManifest, error) {
	var candidates []layoutManifest
	for _, descriptor := range index.Manifests {
		if isAttestation(descriptor) {
			continue
		}
		found, err := walkManifest(layoutPath, descriptor, nil)
		if err != nil {
			return layoutManifest{}, err
		}
		candidates = append(candidates, found...)
	}
	if len(candidates) == 0 {
		return layoutManifest{}, errors.New("no image manifests found in OCI index")
	}
	candidates = dedupeManifests(candidates)

	decodePlatform := func(candidate layoutManifest) Platform {
		if candidate.platform.OS != "" && candidate.platform.Architecture != "" {
			return candidate.platform
		}
		raw, err := readVerifiedBlob(layoutPath, candidate.descriptor)
		if err != nil {
			return candidate.platform
		}
		var manifest ocispec.Manifest
		if err := json.Unmarshal(raw, &manifest); err != nil {
			return candidate.platform
		}
		rawConfig, err := readVerifiedBlob(layoutPath, manifest.Config)
		if err != nil {
			return candidate.platform
		}
		var config ocispec.Image
		if err := json.Unmarshal(rawConfig, &config); err != nil {
			return candidate.platform
		}
		return Platform{OS: config.OS, Architecture: config.Architecture, Variant: config.Variant}
	}

	if requested != nil {
		want := Platform{OS: requested.OS, Architecture: requested.Architecture, Variant: requested.Variant}
		var matches []layoutManifest
		for _, candidate := range candidates {
			p := decodePlatform(candidate)
			if platformMatches(p, want) {
				matches = append(matches, candidate)
			}
		}
		switch len(matches) {
		case 1:
			return matches[0], nil
		case 0:
			return layoutManifest{}, fmt.Errorf("no image found for requested platform %s", requested.String())
		default:
			return layoutManifest{}, fmt.Errorf("multiple images found for requested platform %s", requested.String())
		}
	}

	if len(candidates) == 1 {
		return candidates[0], nil
	}

	host := Platform{OS: runtime.GOOS, Architecture: runtime.GOARCH}
	var hostMatches []layoutManifest
	for _, candidate := range candidates {
		if platformMatches(decodePlatform(candidate), host) {
			hostMatches = append(hostMatches, candidate)
		}
	}
	switch len(hostMatches) {
	case 1:
		return hostMatches[0], nil
	case 0:
		return layoutManifest{}, errors.New("OCI index contains multiple platforms and none match the host platform; specify a platform")
	default:
		return layoutManifest{}, errors.New("OCI index contains multiple images for the host platform; specify a platform")
	}
}

func dedupeManifests(candidates []layoutManifest) []layoutManifest {
	seen := make(map[string]bool, len(candidates))
	result := make([]layoutManifest, 0, len(candidates))
	for _, candidate := range candidates {
		key := candidate.descriptor.Digest.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, candidate)
	}
	return result
}

func walkManifest(layoutPath string, descriptor ocispec.Descriptor, inherited *ocispec.Platform) ([]layoutManifest, error) {
	if isAttestation(descriptor) {
		return nil, nil
	}
	mediaType := string(descriptor.MediaType)
	switch {
	case isIndexMediaType(mediaType):
		raw, err := readVerifiedBlob(layoutPath, descriptor)
		if err != nil {
			return nil, fmt.Errorf("unable to read nested index %s: %w", descriptor.Digest, err)
		}
		var nested ocispec.Index
		if err := json.Unmarshal(raw, &nested); err != nil {
			return nil, fmt.Errorf("unable to decode nested index %s: %w", descriptor.Digest, err)
		}
		platform := inherited
		if descriptor.Platform != nil {
			platform = descriptor.Platform
		}
		var result []layoutManifest
		for _, child := range nested.Manifests {
			found, err := walkManifest(layoutPath, child, platform)
			if err != nil {
				return nil, err
			}
			result = append(result, found...)
		}
		return result, nil
	case isImageMediaType(mediaType):
		platform := Platform{}
		if inherited != nil {
			platform = Platform{OS: inherited.OS, Architecture: inherited.Architecture, Variant: inherited.Variant}
		}
		if descriptor.Platform != nil {
			platform = Platform{OS: descriptor.Platform.OS, Architecture: descriptor.Platform.Architecture, Variant: descriptor.Platform.Variant}
		}
		return []layoutManifest{{
			descriptor: descriptor,
			platform:   platform,
		}}, nil
	default:
		return nil, nil
	}
}

func isIndexMediaType(mediaType string) bool {
	return mediaType == ocispec.MediaTypeImageIndex ||
		mediaType == "application/vnd.docker.distribution.manifest.list.v2+json"
}

func isImageMediaType(mediaType string) bool {
	return mediaType == ocispec.MediaTypeImageManifest ||
		mediaType == "application/vnd.docker.distribution.manifest.v2+json"
}

func isAttestation(descriptor ocispec.Descriptor) bool {
	if descriptor.Annotations != nil && descriptor.Annotations["vnd.docker.reference.type"] == "attestation-manifest" {
		return true
	}
	return descriptor.Platform != nil && descriptor.Platform.OS == "unknown" && descriptor.Platform.Architecture == "unknown"
}

func platformMatches(actual, requested Platform) bool {
	if requested.OS != "" && actual.OS != requested.OS {
		return false
	}
	if requested.Architecture != "" && actual.Architecture != requested.Architecture {
		return false
	}
	if requested.Variant != "" && actual.Variant != requested.Variant {
		return false
	}
	return true
}

func readVerifiedBlob(layoutPath string, descriptor ocispec.Descriptor) ([]byte, error) {
	if len(descriptor.Data) > 0 {
		if descriptor.Size > 0 && int64(len(descriptor.Data)) != descriptor.Size {
			return nil, fmt.Errorf("inline digest %s size mismatch: descriptor=%d actual=%d", descriptor.Digest, descriptor.Size, len(descriptor.Data))
		}
		if err := verifyDigest(descriptor.Digest, descriptor.Data); err != nil {
			return nil, err
		}
		return descriptor.Data, nil
	}
	blobPath, err := blobPath(layoutPath, descriptor.Digest)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(blobPath)
	if err != nil {
		return nil, err
	}
	if descriptor.Size > 0 && int64(len(data)) != descriptor.Size {
		return nil, fmt.Errorf("digest %s size mismatch: descriptor=%d actual=%d", descriptor.Digest, descriptor.Size, len(data))
	}
	if err := verifyDigest(descriptor.Digest, data); err != nil {
		return nil, err
	}
	return data, nil
}

func blobPath(layoutPath string, dgst digest.Digest) (string, error) {
	if err := dgst.Validate(); err != nil {
		return "", err
	}
	algorithm := string(dgst.Algorithm())
	encoded := dgst.Encoded()
	if strings.ContainsAny(algorithm, `/\`) || strings.ContainsAny(encoded, `/\`) {
		return "", fmt.Errorf("invalid digest %q", dgst)
	}
	return filepath.Join(layoutPath, "blobs", algorithm, encoded), nil
}

func verifyDigest(expected digest.Digest, data []byte) error {
	switch expected.Algorithm() {
	case digest.SHA256:
		sum := sha256.Sum256(data)
		actual := digest.NewDigestFromEncoded(digest.SHA256, hex.EncodeToString(sum[:]))
		if actual != expected {
			return fmt.Errorf("digest mismatch: expected %s, got %s", expected, actual)
		}
		return nil
	default:
		actual := digest.NewDigestFromBytes(expected.Algorithm(), data)
		if actual != expected {
			return fmt.Errorf("digest mismatch: expected %s, got %s", expected, actual)
		}
		return nil
	}
}
