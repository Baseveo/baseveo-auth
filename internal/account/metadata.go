package account

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
)

// Caps of the metadata objects, in compact JSON. Both objects travel in every access token, which
// must fit in nginx's default 8 KB header line: the hybrid signature alone takes
// about 4.5 KB. Two caps rather than a shared one, so that a user filling their own metadata never
// stops an administrator from writing app_metadata, whose cap includes the provider keys.
const (
	MaximumUserMetadataBytes = 1024
	MaximumAppMetadataBytes  = 512
)

// Provider names kept in app_metadata. EmailProvider covers passwords, email links and codes;
// OAuth sign-ins use the provider's own name.
const (
	EmailProvider       = "email"
	providerKey         = "provider"
	providersKey        = "providers"
	reservedKeysMessage = "provider and providers are kept by the service"
)

// ErrInvalidMetadata is the kind of every MetadataError.
var ErrInvalidMetadata = errors.New("invalid metadata")

// Reasons of a MetadataError.
const (
	ReasonMetadataTooLarge    = "metadata_too_large"
	ReasonReservedMetadataKey = "reserved_metadata_key"
)

// MetadataError refuses a metadata change, naming the request field at fault.
type MetadataError struct {
	Field   string
	Reason  string
	Message string
}

func (metadataError *MetadataError) Error() string { return metadataError.Message }

func (metadataError *MetadataError) Unwrap() error { return ErrInvalidMetadata }

// Metadata is a JSON object of user_metadata or app_metadata. Values stay raw JSON: the
// service never reads them, except for the provider keys it keeps in app_metadata.
type Metadata map[string]json.RawMessage

// Merged returns metadata with changes applied: each key of changes replaces the key of the same
// name, a key set to null is removed, and the other keys stay. Neither map is modified.
func (metadata Metadata) Merged(changes Metadata) Metadata {
	merged := make(Metadata, len(metadata)+len(changes))
	maps.Copy(merged, metadata)
	for key, value := range changes {
		if string(value) == "null" {
			delete(merged, key)
			continue
		}
		merged[key] = value
	}
	return merged
}

// orEmpty gives an empty object for nil, so that the API and the token always show an object.
func (metadata Metadata) orEmpty() Metadata {
	if metadata == nil {
		return Metadata{}
	}
	return metadata
}

// checkSize refuses metadata over maximum bytes in compact JSON.
func (metadata Metadata) checkSize(field string, maximum int) error {
	encoded, err := json.Marshal(metadata.orEmpty())
	if err != nil {
		return fmt.Errorf("encode %s: %w", field, err)
	}
	if len(encoded) > maximum {
		return &MetadataError{
			Field:   field,
			Reason:  ReasonMetadataTooLarge,
			Message: fmt.Sprintf("%s takes %d bytes in compact JSON, over the limit of %d", field, len(encoded), maximum),
		}
	}
	return nil
}

// checkNoReservedKeys refuses an app_metadata change that touches the keys the service keeps.
func checkNoReservedKeys(changes Metadata) error {
	for _, key := range []string{providerKey, providersKey} {
		if _, found := changes[key]; found {
			return &MetadataError{Field: "app_metadata", Reason: ReasonReservedMetadataKey, Message: reservedKeysMessage}
		}
	}
	return nil
}
