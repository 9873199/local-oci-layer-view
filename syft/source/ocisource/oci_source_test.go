package ocisource_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	digest "github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"

	"github.com/anchore/stereoscope/pkg/image"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/source"
)

func TestOCISourceFinalViewAndPackageEvidence(t *testing.T) {
	root := writeLayout(t, testImage{
		os: "linux", architecture: "amd64",
		layers: [][]testEntry{
			{regular("opt/app/package.json", `{"name":"historical","version":"1.0.0"}`)},
			{regular("opt/app/.wh.package.json", "")},
			{regular("opt/app/package.json", `{"name":"final","version":"2.0.0"}`)},
		},
	})

	src, err := syft.GetSource(context.Background(), root, syft.DefaultGetSourceConfig().WithSources("oci-dir"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, src.Close()) })

	viewer, ok := src.(source.OCILayerViewProvider)
	require.True(t, ok)
	view := viewer.OCILayerView()
	require.NotNil(t, view)
	assert.Equal(t, "linux/amd64", view.Platform.String())
	assert.Contains(t, view.HistoricalPaths(), "/opt/app/package.json")
	provenance, ok := view.Provenance("/opt/app/package.json")
	require.True(t, ok)
	assert.Equal(t, view.ImageDigest, provenance.ImageDigest)
	assert.Equal(t, view.Layers[2].Digest, provenance.LayerDigest)
	assert.Equal(t, 2, provenance.LayerIndex)

	historical, ok := src.(interface {
		HistoricalResolver() (file.Resolver, error)
	})
	require.True(t, ok)
	historicalResolver, err := historical.HistoricalResolver()
	require.NoError(t, err)
	historicalLocations, err := historicalResolver.FilesByPath("/opt/app/package.json")
	require.NoError(t, err)
	require.Len(t, historicalLocations, 1)
	assert.Equal(t, file.HiddenAnnotation, historicalLocations[0].Annotations[file.VisibleAnnotationKey])

	resolver, err := src.FileResolver(source.SquashedScope)
	require.NoError(t, err)
	locations, err := resolver.FilesByPath("/opt/app/package.json")
	require.NoError(t, err)
	require.Len(t, locations, 1)
	reader, err := resolver.FileContentsByLocation(locations[0])
	require.NoError(t, err)
	content, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.NoError(t, reader.Close())
	assert.Contains(t, string(content), `"final"`)

	sbom, err := syft.CreateSBOM(context.Background(), src, syft.DefaultCreateSBOMConfig())
	require.NoError(t, err)
	var names []string
	for p := range sbom.Artifacts.Packages.Enumerate() {
		names = append(names, p.Name)
		if p.Name == "final" {
			foundEvidence := false
			for _, location := range p.Locations.ToSlice() {
				if location.Annotations[file.ProvenanceLayerPathAnnotation] != "/opt/app/package.json" {
					continue
				}
				foundEvidence = true
				assert.Equal(t, view.ImageDigest, location.Annotations[file.ProvenanceImageDigestAnnotation])
				assert.Equal(t, view.Layers[2].Digest, location.Annotations[file.ProvenanceLayerDigestAnnotation])
				assert.NotEmpty(t, location.Annotations[file.ProvenanceContentDigestAnnotation])
			}
			assert.True(t, foundEvidence)
		}
	}
	assert.ElementsMatch(t, []string{"final"}, names)
}

func TestOCISourceAllLayersMarksHistoricalEvidence(t *testing.T) {
	root := writeLayout(t, testImage{
		os: "linux", architecture: "amd64",
		layers: [][]testEntry{
			{regular("opt/app/package.json", `{"name":"historical","version":"1.0.0"}`)},
			{regular("opt/app/.wh.package.json", "")},
			{regular("opt/app/package.json", `{"name":"final","version":"2.0.0"}`)},
		},
	})

	src, err := syft.GetSource(context.Background(), root, syft.DefaultGetSourceConfig().WithSources("oci-dir"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, src.Close()) })

	cfg := syft.DefaultCreateSBOMConfig().WithSearchConfig(
		cataloging.DefaultSearchConfig().WithScope(source.AllLayersScope),
	)
	sbom, err := syft.CreateSBOM(context.Background(), src, cfg)
	require.NoError(t, err)

	byName := map[string]bool{}
	for p := range sbom.Artifacts.Packages.Enumerate() {
		for _, location := range p.Locations.ToSlice() {
			if location.Annotations[file.ProvenanceHistoricalAnnotation] == "true" {
				byName[p.Name] = true
			}
		}
	}
	assert.True(t, byName["historical"], "historical package must be identified as historical")
	assert.False(t, byName["final"], "final package must not be marked historical")
}

func TestOCISourceOpaqueKeepsOnlyUpperPackageInFinalSBOM(t *testing.T) {
	root := writeLayout(t, testImage{
		os: "linux", architecture: "amd64",
		layers: [][]testEntry{
			{
				regular("opt/data/old/package.json", `{"name":"opaque-old","version":"1.0.0"}`),
			},
			{
				regular("opt/data/.wh..wh..opq", ""),
				regular("opt/data/new/package.json", `{"name":"opaque-new","version":"2.0.0"}`),
			},
			{
				// A later directory entry must not resurrect old/.
				regular("opt/data/package.json", `{"name":"opaque-later","version":"3.0.0"}`),
			},
		},
	})

	src, err := syft.GetSource(context.Background(), root, syft.DefaultGetSourceConfig().WithSources("oci-dir"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, src.Close()) })

	sbom, err := syft.CreateSBOM(context.Background(), src, syft.DefaultCreateSBOMConfig())
	require.NoError(t, err)
	var names []string
	for p := range sbom.Artifacts.Packages.Enumerate() {
		names = append(names, p.Name)
	}
	assert.ElementsMatch(t, []string{"opaque-new", "opaque-later"}, names)
	assert.NotContains(t, names, "opaque-old")
}

func TestOCISourcePlatformIsolation(t *testing.T) {
	root := writeLayout(t,
		testImage{
			os: "linux", architecture: "amd64",
			layers: [][]testEntry{{regular("pkg/package.json", `{"name":"amd64","version":"1.0.0"}`)}},
		},
		testImage{
			os: "linux", architecture: "arm64",
			layers: [][]testEntry{{regular("pkg/package.json", `{"name":"arm64","version":"1.0.0"}`)}},
		},
	)

	for arch, want := range map[string]string{"amd64": "amd64", "arm64": "arm64"} {
		t.Run(arch, func(t *testing.T) {
			platform, err := image.NewPlatform("linux/" + arch)
			require.NoError(t, err)
			src, err := syft.GetSource(
				context.Background(),
				root,
				syft.DefaultGetSourceConfig().WithSources("oci-dir").WithPlatform(platform),
			)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, src.Close()) })

			metadata := src.Describe().Metadata.(source.ImageMetadata)
			assert.Equal(t, arch, metadata.Architecture)
			sbom, err := syft.CreateSBOM(context.Background(), src, syft.DefaultCreateSBOMConfig())
			require.NoError(t, err)
			var names []string
			for p := range sbom.Artifacts.Packages.Enumerate() {
				names = append(names, p.Name)
			}
			assert.Equal(t, []string{want}, names)
		})
	}
}

type testEntry struct {
	name     string
	body     string
	typeflag byte
	mode     int64
}

type testImage struct {
	os           string
	architecture string
	variant      string
	layers       [][]testEntry
}

func regular(name, body string) testEntry {
	return testEntry{name: name, body: body, typeflag: tar.TypeReg, mode: 0o644}
}

func writeLayout(t *testing.T, images ...testImage) string {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o644))
	var manifests []ocispec.Descriptor
	for _, spec := range images {
		config := ocispec.Image{
			Platform: ocispec.Platform{OS: spec.os, Architecture: spec.architecture, Variant: spec.variant},
			RootFS:   ocispec.RootFS{Type: "layers"},
		}
		var layers []ocispec.Descriptor
		for _, entries := range spec.layers {
			uncompressed := tarBytes(t, entries)
			compressed := gzipBytes(t, uncompressed)
			config.RootFS.DiffIDs = append(config.RootFS.DiffIDs, digest.FromBytes(uncompressed))
			layers = append(layers, writeBlob(t, root, compressed, ocispec.MediaTypeImageLayerGzip))
		}
		rawConfig, err := json.Marshal(config)
		require.NoError(t, err)
		configDesc := writeBlob(t, root, rawConfig, ocispec.MediaTypeImageConfig)
		manifest := ocispec.Manifest{
			Versioned: specs.Versioned{SchemaVersion: 2},
			MediaType: ocispec.MediaTypeImageManifest,
			Config:    configDesc,
			Layers:    layers,
		}
		rawManifest, err := json.Marshal(manifest)
		require.NoError(t, err)
		desc := writeBlob(t, root, rawManifest, ocispec.MediaTypeImageManifest)
		desc.Platform = &ocispec.Platform{OS: spec.os, Architecture: spec.architecture, Variant: spec.variant}
		manifests = append(manifests, desc)
	}
	index := ocispec.Index{
		Versioned: specs.Versioned{SchemaVersion: 2},
		MediaType: ocispec.MediaTypeImageIndex,
		Manifests: manifests,
	}
	rawIndex, err := json.Marshal(index)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(root, "index.json"), rawIndex, 0o644))
	return root
}

func tarBytes(t *testing.T, entries []testEntry) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, entry := range entries {
		require.NoError(t, writer.WriteHeader(&tar.Header{
			Name:     entry.name,
			Typeflag: entry.typeflag,
			Mode:     entry.mode,
			Size:     int64(len(entry.body)),
		}))
		if entry.body != "" {
			_, err := writer.Write([]byte(entry.body))
			require.NoError(t, err)
		}
	}
	require.NoError(t, writer.Close())
	return buffer.Bytes()
}

func gzipBytes(t *testing.T, input []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	_, err := writer.Write(input)
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	return buffer.Bytes()
}

func writeBlob(t *testing.T, root string, data []byte, mediaType string) ocispec.Descriptor {
	t.Helper()
	sum := sha256.Sum256(data)
	encoded := hex.EncodeToString(sum[:])
	dir := filepath.Join(root, "blobs", "sha256")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, encoded), data, 0o644))
	return ocispec.Descriptor{
		MediaType: mediaType,
		Digest:    digest.NewDigestFromEncoded(digest.SHA256, encoded),
		Size:      int64(len(data)),
	}
}
