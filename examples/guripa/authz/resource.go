package authz

// Resource represents any target or asset protected by the authorization framework.
// Can represent any identifier scheme (e.g. HRI, URI, ARN, REST path, hierarchical slug).
type Resource interface {
	// URI returns the canonical identifier or path of the resource (e.g. "hri:home:sensor/temp", "document:123", "org/repo/branch").
	URI() string
	// Type returns the category or schema of the resource (e.g. "sensor", "document", "user", "database").
	Type() string
	// Properties returns arbitrary metadata or attributes of the resource (e.g., owner, status, sensitivity).
	Properties() map[string]any
}

// SimpleResource is a reference in-memory implementation of Resource.
type SimpleResource struct {
	ResourceURI  string
	ResourceType string
	Props        map[string]any
}

// NewResource creates a SimpleResource.
func NewResource(uri, resType string) *SimpleResource {
	return &SimpleResource{
		ResourceURI:  uri,
		ResourceType: resType,
		Props:        make(map[string]any),
	}
}

func (r SimpleResource) URI() string {
	return r.ResourceURI
}

func (r SimpleResource) Type() string {
	return r.ResourceType
}

func (r SimpleResource) Properties() map[string]any {
	if r.Props == nil {
		return map[string]any{}
	}
	return r.Props
}
