package oci

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anchore/stereoscope/pkg/image"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestViewWhiteoutAndRecreate(t *testing.T) {
	root := writeTestLayout(t, testImage{
		os: "linux", architecture: "amd64",
		layers: [][]testEntry{
			{regular("opt/app/package.json", `{"name":"old","version":"1.0.0"}`)},
			{whiteout("opt/app/.wh.package.json")},
			{regular("opt/app/package.json", `{"name":"new","version":"2.0.0"}`)},
		},
	})

	view, err := Open(root)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, view.Close()) })

	current, ok := view.File("/opt/app/package.json")
	require.True(t, ok)
	assert.Equal(t, StatusVisible, current.Status)
	assert.Equal(t, 2, current.LayerIndex)
	assert.NotEmpty(t, current.ContentDigest)

	content, err := view.ReadFile("/opt/app/package.json")
	require.NoError(t, err)
	assert.Contains(t, string(content), `"new"`)

	var old *File
	for _, record := range view.History {
		if record.Path == "/opt/app/package.json" && record.LayerIndex == 0 {
			old = record
		}
	}
	require.NotNil(t, old)
	assert.False(t, old.Visible)
	assert.Equal(t, StatusHistorical, old.Status)

	deletions := view.DeletionsFor("/opt/app/package.json")
	require.Len(t, deletions, 1)
	assert.Equal(t, DeletedByWhiteout, deletions[0].Reason)
	assert.Equal(t, 1, deletions[0].LayerIndex)
	assert.Contains(t, view.HistoricalPaths(), "/opt/app/package.json")
}

func TestViewOpaqueDoesNotReappearUnderLaterDirectory(t *testing.T) {
	root := writeTestLayout(t, testImage{
		os: "linux", architecture: "amd64",
		layers: [][]testEntry{
			{
				regular("opt/data/old.txt", "old"),
				regular("opt/data/stale.txt", "stale"),
			},
			{
				whiteout("opt/data/.wh..wh..opq"),
				regular("opt/data/new.txt", "new"),
			},
			{
				directory("opt/data"),
				regular("opt/data/later.txt", "later"),
			},
		},
	})

	view, err := Open(root)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, view.Close()) })

	paths := view.VisiblePaths()
	assert.Contains(t, paths, "/opt/data/new.txt")
	assert.Contains(t, paths, "/opt/data/later.txt")
	assert.NotContains(t, paths, "/opt/data/old.txt")
	assert.NotContains(t, paths, "/opt/data/stale.txt")

	for _, hidden := range []string{"/opt/data/old.txt", "/opt/data/stale.txt"} {
		deletions := view.DeletionsFor(hidden)
		require.NotEmpty(t, deletions)
		assert.Equal(t, DeletedByOpaque, deletions[0].Reason)
	}
}

func TestViewFileDirectorySwaps(t *testing.T) {
	root := writeTestLayout(t, testImage{
		os: "linux", architecture: "amd64",
		layers: [][]testEntry{
			{regular("swap", "was a file")},
			{regular("swap/child.txt", "child")},
			{regular("swap", "file again")},
		},
	})

	view, err := Open(root)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, view.Close()) })

	final, ok := view.File("/swap")
	require.True(t, ok)
	assert.Equal(t, "regular", final.Type)
	assert.Equal(t, 2, final.LayerIndex)
	assert.NotContains(t, view.VisiblePaths(), "/swap/child.txt")

	deletions := view.DeletionsFor("/swap/child.txt")
	require.NotEmpty(t, deletions)
	assert.Equal(t, DeletedByFileReplacement, deletions[0].Reason)

	implicit := view.DeletionsFor("/swap")
	require.NotEmpty(t, implicit)
	assert.Equal(t, DeletedByImplicitDirectory, implicit[0].Reason)
}

func TestViewForgedTarPathsStayVirtual(t *testing.T) {
	root := writeTestLayout(t, testImage{
		os: "linux", architecture: "amd64",
		layers: [][]testEntry{
			{
				regular("/../../tmp/syft-oci-virtual-only", "absolute"),
				regular("../../tmp/syft-oci-virtual-only-2", "relative"),
				regular("etc/passwd", "image passwd"),
				symlink("absolute-link", "/etc/passwd"),
				symlink("relative-link", "../../etc/passwd"),
				hardlink("hard-link", "etc/passwd"),
				regular("duplicate.txt", "first"),
				regular("duplicate.txt", "second"),
			},
		},
	})

	view, err := Open(root)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, view.Close()) })

	assert.Contains(t, view.VisiblePaths(), "/tmp/syft-oci-virtual-only")
	assert.Contains(t, view.VisiblePaths(), "/tmp/syft-oci-virtual-only-2")

	for _, link := range []string{"/absolute-link", "/relative-link", "/hard-link"} {
		target, err := view.Resolve(link)
		require.NoError(t, err)
		assert.Equal(t, "/etc/passwd", target.Path)
		content, err := view.ReadFile(link)
		require.NoError(t, err)
		assert.Equal(t, "image passwd", string(content))
	}

	duplicate, err := view.ReadFile("/duplicate.txt")
	require.NoError(t, err)
	assert.Equal(t, "second", string(duplicate))

	outside := filepath.Join(t.TempDir(), "syft-oci-host-escape")
	_, err = os.Stat(outside)
	assert.True(t, os.IsNotExist(err))
}

func TestViewUnresolvedLinkIsNotDeletion(t *testing.T) {
	root := writeTestLayout(t, testImage{
		os: "linux", architecture: "amd64",
		layers: [][]testEntry{
			{symlink("broken", "/missing/path")},
		},
	})

	view, err := Open(root)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, view.Close()) })

	record, ok := view.File("/broken")
	require.True(t, ok)
	assert.Equal(t, StatusUnresolvedLink, record.Status)
	assert.Empty(t, view.DeletionsFor("/broken"))
	_, err = view.Open("/broken")
	require.ErrorIs(t, err, ErrUnresolvedLink)
}

func TestViewMultiPlatformSelection(t *testing.T) {
	root := writeTestLayout(t,
		testImage{
			os: "linux", architecture: "amd64",
			layers: [][]testEntry{{regular("pkg/package.json", `{"name":"amd64"}`)}},
		},
		testImage{
			os: "linux", architecture: "arm64",
			layers: [][]testEntry{{regular("pkg/package.json", `{"name":"arm64"}`)}},
		},
	)

	amd64, err := Open(root, WithPlatformString("linux/amd64"))
	require.NoError(t, err)
	defer amd64.Close()
	arm64, err := Open(root, WithPlatformString("linux/arm64"))
	require.NoError(t, err)
	defer arm64.Close()

	assert.Equal(t, "amd64", amd64.Platform.Architecture)
	assert.Equal(t, "arm64", arm64.Platform.Architecture)
	assert.NotEqual(t, amd64.ImageDigest, arm64.ImageDigest)

	amd64Content, err := amd64.ReadFile("/pkg/package.json")
	require.NoError(t, err)
	arm64Content, err := arm64.ReadFile("/pkg/package.json")
	require.NoError(t, err)
	assert.Contains(t, string(amd64Content), "amd64")
	assert.Contains(t, string(arm64Content), "arm64")

	_, err = Open(root, WithPlatform(&image.Platform{OS: "linux", Architecture: "ppc64le"}))
	require.ErrorContains(t, err, "ppc64le")
}

func TestViewCorruptLayerPreservesPriorEvidence(t *testing.T) {
	root := writeTestLayout(t, testImage{
		os: "linux", architecture: "amd64",
		layers: [][]testEntry{
			{regular("pkg/package.json", `{"name":"kept"}`)},
			{regular("pkg/other.txt", "will corrupt")},
		},
	})

	// Corrupt the top layer blob without updating its descriptor.
	rawIndex, err := os.ReadFile(filepath.Join(root, "index.json"))
	require.NoError(t, err)
	var index struct {
		Manifests []struct {
			Digest string `json:"digest"`
		} `json:"manifests"`
	}
	require.NoError(t, json.Unmarshal(rawIndex, &index))
	require.Len(t, index.Manifests, 1)
	manifestDigest := index.Manifests[0].Digest
	rawManifest, err := os.ReadFile(filepath.Join(root, "blobs", "sha256", strings.TrimPrefix(manifestDigest, "sha256:")))
	require.NoError(t, err)
	var manifest struct {
		Layers []struct {
			Digest string `json:"digest"`
		} `json:"layers"`
	}
	require.NoError(t, json.Unmarshal(rawManifest, &manifest))
	require.Len(t, manifest.Layers, 2)
	topLayer := strings.TrimPrefix(manifest.Layers[1].Digest, "sha256:")
	require.NoError(t, os.WriteFile(filepath.Join(root, "blobs", "sha256", topLayer), []byte("not a gzip layer"), 0o644))

	view, err := Open(root)
	require.Error(t, err)
	require.NotNil(t, view)
	assert.True(t, view.Incomplete)
	record, ok := view.File("/pkg/package.json")
	require.True(t, ok)
	assert.Equal(t, StatusVisible, record.Status)
	require.NotEmpty(t, view.History)
}

func TestViewJSONRoundTrip(t *testing.T) {
	root := writeTestLayout(t, testImage{
		os: "linux", architecture: "amd64",
		layers: [][]testEntry{{regular("pkg/package.json", `{"name":"json"}`)}},
	})
	view, err := Open(root)
	require.NoError(t, err)
	defer view.Close()

	raw, err := json.Marshal(view)
	require.NoError(t, err)
	var restored View
	require.NoError(t, json.Unmarshal(raw, &restored))
	assert.Equal(t, view.ImageDigest, restored.ImageDigest)
	assert.Equal(t, view.Platform, restored.Platform)
	require.Len(t, restored.Files, len(view.Files))
	found := false
	for _, record := range restored.Files {
		if record.Path == "/pkg/package.json" {
			found = true
		}
	}
	assert.True(t, found)
}
