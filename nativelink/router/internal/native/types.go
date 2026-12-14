package native

import (
	"context"
	"encoding/json"
)

// Device is persisted before provisioning. Adapter fields are checkpoints for
// reconciliation, not a second copy of the native WireGuard configuration.
type Device struct {
	ID                 string          `json:"id"`
	Name               string          `json:"name"`
	Platform           string          `json:"platform"`
	SecretHash         string          `json:"secret_hash"`
	InviteHash         string          `json:"invite_hash"`
	Mode               string          `json:"mode"`
	Status             string          `json:"status"`
	Interface          string          `json:"interface,omitempty"`
	InterfaceID        string          `json:"interface_id,omitempty"`
	InterfacePublicKey string          `json:"interface_public_key,omitempty"`
	PeerID             string          `json:"peer_id,omitempty"`
	PeerPublicKey      string          `json:"peer_public_key,omitempty"`
	CreatedAt          int64           `json:"created_at"`
	LastSeen           int64           `json:"last_seen,omitempty"`
	Revision           string          `json:"revision,omitempty"`
	Generation         uint64          `json:"generation"`
	AppliedRevision    string          `json:"applied_revision,omitempty"`
	Config             json.RawMessage `json:"config,omitempty"`
}

type Backend interface {
	// Ensure must reconcile by device ownership, survive a lost native response,
	// and apply the requested access/lend/both mode through native APIs.
	Ensure(context.Context, *Device) (json.RawMessage, error)
	Revoke(context.Context, *Device) error
}

func ValidMode(mode string) bool {
	return mode == "access" || mode == "lend" || mode == "both"
}
