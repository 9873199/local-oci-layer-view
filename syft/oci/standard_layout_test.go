package oci

import (
	"bytes"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpenStandardLayout(t *testing.T) {
	layer := static.NewLayer(buildTar(t, []testEntry{
		regular("usr/share/example/package.json", `{"name":"standard"}`),
	}), types.OCIUncompressedLayer)
	img, err := mutate.AppendLayers(empty.Image, layer)
	require.NoError(t, err)
	img = mutate.MediaType(img, types.OCIManifestSchema1)
	config, err := img.ConfigFile()
	require.NoError(t, err)
	config.OS = "linux"
	config.Architecture = "amd64"
	img, err = mutate.ConfigFile(img, config)
	require.NoError(t, err)

	root := t.TempDir()
	path, err := layout.Write(root, empty.Index)
	require.NoError(t, err)
	require.NoError(t, path.AppendImage(img,
		layout.WithPlatform(v1.Platform{OS: "linux", Architecture: "amd64"}),
		layout.WithAnnotations(map[string]string{"org.opencontainers.image.ref.name": "standard:latest"}),
	))

	view, err := Open(root, WithPlatformString("linux/amd64"))
	require.NoError(t, err)
	defer view.Close()

	content, err := view.ReadFile("/usr/share/example/package.json")
	require.NoError(t, err)
	assert.True(t, bytes.Contains(content, []byte("standard")))
	assert.Equal(t, []string{"standard:latest"}, view.Tags)
}
