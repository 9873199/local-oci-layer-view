package file

import "strconv"

// OCI provenance annotation keys. These annotations are attached to file
// locations returned by OCI layout sources so package evidence can be tied
// back to the exact image, layer, and layer member that supplied the bytes.
const (
	// ProvenanceImageDigestAnnotation is the digest of the selected image
	// manifest (the platform-specific manifest, not a multi-platform index).
	ProvenanceImageDigestAnnotation = "oci.image.digest"

	// ProvenanceLayerDigestAnnotation is the digest of the layer blob that
	// supplied the file contents.
	ProvenanceLayerDigestAnnotation = "oci.layer.digest"

	// ProvenanceLayerIndexAnnotation is the zero-based index of the layer in
	// the selected image manifest.
	ProvenanceLayerIndexAnnotation = "oci.layer.index"

	// ProvenanceLayerPathAnnotation is the normalized path of the member inside
	// the layer tar. This path is always in the virtual image space.
	ProvenanceLayerPathAnnotation = "oci.layer.path"

	// ProvenanceContentDigestAnnotation is the digest of the file contents.
	ProvenanceContentDigestAnnotation = "oci.content.digest"

	// ProvenanceStatusAnnotation records whether the path is visible in the
	// final root filesystem, hidden by a later layer, or a link that could not
	// be resolved.
	ProvenanceStatusAnnotation = "oci.status"

	// ProvenanceHistoricalAnnotation is set to "true" when a location only
	// exists in an earlier layer and is not part of the final image view.
	ProvenanceHistoricalAnnotation = "oci.historical"

	// ProvenanceDeletionReasonAnnotation records why a historical path is no
	// longer visible (whiteout, opaque directory, or replacement).
	ProvenanceDeletionReasonAnnotation = "oci.deletion.reason"

	// ProvenanceLinkTargetAnnotation records the normalized target of a
	// symbolic or hard link in the virtual image space.
	ProvenanceLinkTargetAnnotation = "oci.link.target"
)

const (
	// ProvenanceStatusVisible means the path is present in the final view.
	ProvenanceStatusVisible = "visible"
	// ProvenanceStatusHistorical means the path was present in a layer but is
	// hidden in the final view.
	ProvenanceStatusHistorical = "historical"
	// ProvenanceStatusUnresolvedLink means the link itself is visible, but its
	// target could not be resolved inside the image.
	ProvenanceStatusUnresolvedLink = "unresolved-link"
)

// Provenance is a serializable record of where a file came from in an OCI
// image. It intentionally contains no host filesystem paths.
type Provenance struct {
	ImageDigest   string `json:"imageDigest,omitempty"`
	LayerDigest   string `json:"layerDigest,omitempty"`
	LayerIndex    int    `json:"layerIndex"`
	LayerPath     string `json:"layerPath,omitempty"`
	ContentDigest string `json:"contentDigest,omitempty"`
	Status        string `json:"status,omitempty"`
	Historical    bool   `json:"historical,omitempty"`
	Deletion      string `json:"deletionReason,omitempty"`
	LinkTarget    string `json:"linkTarget,omitempty"`
}

// Annotations returns the provenance as location annotation key/value pairs.
func (p Provenance) Annotations() map[string]string {
	result := map[string]string{
		ProvenanceStatusAnnotation: p.Status,
	}
	if p.ImageDigest != "" {
		result[ProvenanceImageDigestAnnotation] = p.ImageDigest
	}
	if p.LayerDigest != "" {
		result[ProvenanceLayerDigestAnnotation] = p.LayerDigest
	}
	if p.LayerIndex >= 0 {
		result[ProvenanceLayerIndexAnnotation] = strconv.Itoa(p.LayerIndex)
	}
	if p.LayerPath != "" {
		result[ProvenanceLayerPathAnnotation] = p.LayerPath
	}
	if p.ContentDigest != "" {
		result[ProvenanceContentDigestAnnotation] = p.ContentDigest
	}
	if p.Historical {
		result[ProvenanceHistoricalAnnotation] = "true"
	}
	if p.Deletion != "" {
		result[ProvenanceDeletionReasonAnnotation] = p.Deletion
	}
	if p.LinkTarget != "" {
		result[ProvenanceLinkTargetAnnotation] = p.LinkTarget
	}
	return result
}

// Apply returns the location with provenance annotations set.
func (p Provenance) Apply(location Location) Location {
	for key, value := range p.Annotations() {
		location = location.WithAnnotation(key, value)
	}
	return location
}

// Provenance reads the OCI provenance annotations from a location.
func (l Location) Provenance() Provenance {
	layerIndex, _ := strconv.Atoi(l.Annotations[ProvenanceLayerIndexAnnotation])
	return Provenance{
		ImageDigest:   l.Annotations[ProvenanceImageDigestAnnotation],
		LayerDigest:   l.Annotations[ProvenanceLayerDigestAnnotation],
		LayerIndex:    layerIndex,
		LayerPath:     l.Annotations[ProvenanceLayerPathAnnotation],
		ContentDigest: l.Annotations[ProvenanceContentDigestAnnotation],
		Status:        l.Annotations[ProvenanceStatusAnnotation],
		Historical:    l.Annotations[ProvenanceHistoricalAnnotation] == "true",
		Deletion:      l.Annotations[ProvenanceDeletionReasonAnnotation],
		LinkTarget:    l.Annotations[ProvenanceLinkTargetAnnotation],
	}
}
