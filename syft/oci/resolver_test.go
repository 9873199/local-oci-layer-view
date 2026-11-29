package oci

import (
	"io"
	"testing"

	stereoscopeFile "github.com/anchore/stereoscope/pkg/file"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/file"
)

func TestResolverFinalAndHistoricalViews(t *testing.T) {
	root := writeTestLayout(t, testImage{
		os: "linux", architecture: "amd64",
		layers: [][]testEntry{
			{regular("pkg/package.json", `{"name":"old"}`)},
			{whiteout("pkg/.wh.package.json")},
			{regular("pkg/package.json", `{"name":"new"}`)},
		},
	})
	view, err := Open(root)
	require.NoError(t, err)
	defer view.Close()

	final := view.FinalResolver()
	finalLocations, err := final.FilesByGlob("**/package.json")
	require.NoError(t, err)
	require.Len(t, finalLocations, 1)
	assert.Equal(t, view.Layers[2].Digest, finalLocations[0].FileSystemID)
	assert.Equal(t, view.ImageDigest, finalLocations[0].Annotations[file.ProvenanceImageDigestAnnotation])
	assert.Equal(t, "/pkg/package.json", finalLocations[0].Annotations[file.ProvenanceLayerPathAnnotation])

	reader, err := final.FileContentsByLocation(finalLocations[0])
	require.NoError(t, err)
	content, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.NoError(t, reader.Close())
	assert.Contains(t, string(content), "new")

	historical := view.HistoricalResolver()
	historicalLocations, err := historical.FilesByPath("/pkg/package.json")
	require.NoError(t, err)
	require.Len(t, historicalLocations, 1)
	assert.Equal(t, view.Layers[0].Digest, historicalLocations[0].FileSystemID)
	assert.Equal(t, file.HiddenAnnotation, historicalLocations[0].Annotations[file.VisibleAnnotationKey])
	assert.Equal(t, "true", historicalLocations[0].Annotations[file.ProvenanceHistoricalAnnotation])

	reader, err = historical.FileContentsByLocation(historicalLocations[0])
	require.NoError(t, err)
	content, err = io.ReadAll(reader)
	require.NoError(t, err)
	require.NoError(t, reader.Close())
	assert.Contains(t, string(content), "old")
}

func TestResolverAllLocationsDoesNotFollowLinks(t *testing.T) {
	root := writeTestLayout(t, testImage{
		os: "linux", architecture: "amd64",
		layers: [][]testEntry{{
			regular("target", "content"),
			symlink("link", "target"),
		}},
	})
	view, err := Open(root)
	require.NoError(t, err)
	defer view.Close()

	var linkLocation *file.Location
	for location := range view.FinalResolver().AllLocations(t.Context()) {
		if location.RealPath == "/link" {
			copied := location
			linkLocation = &copied
		}
	}
	require.NotNil(t, linkLocation)
	assert.Equal(t, "target", linkLocation.Annotations[file.ProvenanceLinkTargetAnnotation])
	metadata, err := view.FinalResolver().FileMetadataByLocation(*linkLocation)
	require.NoError(t, err)
	assert.Equal(t, stereoscopeFile.TypeSymLink, metadata.Type)
}
