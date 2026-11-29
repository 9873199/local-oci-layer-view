package ocisource

import (
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/oci"
)

// LayerView is the public, serializable view used by this source.
type LayerView = oci.View

// FileRecord is one final or historical path in a LayerView.
type FileRecord = oci.File

// Layer is one manifest layer in a LayerView.
type Layer = oci.Layer

// Deletion records why a path disappeared from the final view.
type Deletion = oci.Deletion

// Platform identifies the selected platform-specific manifest.
type Platform = oci.Platform

// FileProvenance is the serializable image/layer/content evidence attached to
// file locations.
type FileProvenance = file.Provenance

// ViewOption configures a local OCI layer view read.
type ViewOption = oci.Option

// Open reads a local OCI layout into a layer view.
var (
	Open               = oci.Open
	OpenContext        = oci.OpenContext
	Read               = oci.Read
	ReadLayout         = oci.ReadLayout
	WithPlatform       = oci.WithPlatform
	WithOSArch         = oci.WithOSArch
	WithPlatformString = oci.WithPlatformString
)
