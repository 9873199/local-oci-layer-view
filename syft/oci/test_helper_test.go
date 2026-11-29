package oci

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	digest "github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"
)

type testEntry struct {
	name     string
	body     string
	typeflag byte
	linkname string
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

func directory(name string) testEntry {
	return testEntry{name: name, typeflag: tar.TypeDir, mode: 0o755}
}

func symlink(name, target string) testEntry {
	return testEntry{name: name, typeflag: tar.TypeSymlink, linkname: target, mode: 0o777}
}

func hardlink(name, target string) testEntry {
	return testEntry{name: name, typeflag: tar.TypeLink, linkname: target, mode: 0o644}
}

func whiteout(name string) testEntry {
	return testEntry{name: name, typeflag: tar.TypeReg, mode: 0o644}
}

func writeTestLayout(t *testing.T, images ...testImage) string {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o644))

	var manifests []ocispec.Descriptor
	for _, imageSpec := range images {
		config := ocispec.Image{
			Platform: ocispec.Platform{
				OS:           imageSpec.os,
				Architecture: imageSpec.architecture,
				Variant:      imageSpec.variant,
			},
			RootFS: ocispec.RootFS{Type: "layers"},
		}
		if config.OS == "" {
			config.OS = "linux"
		}
		if config.Architecture == "" {
			config.Architecture = "amd64"
		}

		var layerDescriptors []ocispec.Descriptor
		for _, layer := range imageSpec.layers {
			uncompressed := buildTar(t, layer)
			compressed := gzipBytes(t, uncompressed)
			diffID := digest.FromBytes(uncompressed)
			config.RootFS.DiffIDs = append(config.RootFS.DiffIDs, diffID)
			layerDescriptors = append(layerDescriptors, writeBlob(t, root, compressed, ocispec.MediaTypeImageLayerGzip))
		}

		rawConfig, err := json.Marshal(config)
		require.NoError(t, err)
		configDescriptor := writeBlob(t, root, rawConfig, ocispec.MediaTypeImageConfig)

		manifest := ocispec.Manifest{
			Versioned: specs.Versioned{SchemaVersion: 2},
			MediaType: ocispec.MediaTypeImageManifest,
			Config:    configDescriptor,
			Layers:    layerDescriptors,
		}
		rawManifest, err := json.Marshal(manifest)
		require.NoError(t, err)
		manifestDescriptor := writeBlob(t, root, rawManifest, ocispec.MediaTypeImageManifest)
		manifestDescriptor.Platform = &ocispec.Platform{
			OS:           config.OS,
			Architecture: config.Architecture,
			Variant:      config.Variant,
		}
		manifests = append(manifests, manifestDescriptor)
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

func buildTar(t *testing.T, entries []testEntry) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, entry := range entries {
		header := &tar.Header{
			Name:     entry.name,
			Typeflag: entry.typeflag,
			Linkname: entry.linkname,
			Mode:     entry.mode,
			Size:     int64(len(entry.body)),
		}
		require.NoError(t, writer.WriteHeader(header))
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
