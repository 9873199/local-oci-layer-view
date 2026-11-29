package source

import (
	"context"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/oci"
)

// OCILayerView is the serializable, read-only view of a local OCI image.
type OCILayerView = oci.View

// OCILayerEntry is one file record in an OCI layer view.
type OCILayerEntry = oci.File

// OCILayer is one layer descriptor in an OCI layer view.
type OCILayer = oci.Layer

// OCIDeletion records why a path disappeared from the final OCI view.
type OCIDeletion = oci.Deletion

// OCIViewPlatform is the platform selected from an OCI index.
type OCIViewPlatform = oci.Platform

// FileProvenance is the serializable image/layer/content evidence attached to
// OCI locations.
type FileProvenance = file.Provenance

// OCILayerViewProvider is implemented by sources that expose the OCI layer
// view used by their file resolver. Callers can inspect final and historical
// paths without doing a second, potentially divergent image read.
type OCILayerViewProvider interface {
	OCILayerView() *oci.View
}

// LayerViewProvider is the shorter form of OCILayerViewProvider.
type LayerViewProvider interface {
	LayerView() *oci.View
}

// ReadOCILayerView reads a local OCI layout into a virtual layer view.
func ReadOCILayerView(path string, opts ...oci.Option) (*oci.View, error) {
	return oci.Open(path, opts...)
}

// ReadOCILayerViewContext reads a local OCI layout with caller cancellation.
func ReadOCILayerViewContext(ctx context.Context, path string, opts ...oci.Option) (*oci.View, error) {
	return oci.OpenContext(ctx, path, opts...)
}
