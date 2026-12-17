package backplane

import (
	"context"
	"sync"
)

// SessionRecorder collects the backplane trusted-action session instance IDs
// created while serving one execution. The executor puts one in the context it
// passes to a scope's Run, and the backplane provider appends each session's
// InstanceId as it is established.
//
// The instance ID is the join key between Trusted Actions' own audit record
// (which names the human operator) and the backplane-api audit event forwarded
// to Splunk (which names the TA service identity, not the operator): the same
// instance identifies the session on both sides.
type SessionRecorder struct {
	mu  sync.Mutex
	ids []string
}

// Add records one backplane session instance ID. Empty IDs are ignored. Safe
// for concurrent use.
func (r *SessionRecorder) Add(instanceID string) {
	if instanceID == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ids = append(r.ids, instanceID)
}

// IDs returns the recorded instance IDs in creation order, or nil when none
// were recorded — so an execution that opened no backplane session leaves the
// audit field unset rather than carrying an empty list.
func (r *SessionRecorder) IDs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.ids) == 0 {
		return nil
	}
	out := make([]string, len(r.ids))
	copy(out, r.ids)
	return out
}

type sessionRecorderKey struct{}

// WithSessionRecorder returns a context carrying rec, so backplane sessions
// established under it record their instance IDs into rec.
func WithSessionRecorder(ctx context.Context, rec *SessionRecorder) context.Context {
	return context.WithValue(ctx, sessionRecorderKey{}, rec)
}

// sessionRecorderFromContext returns the recorder carried by ctx, or nil when
// none is set (the local kubeconfig provider and any caller that does not opt
// in simply record nothing).
func sessionRecorderFromContext(ctx context.Context) *SessionRecorder {
	rec, _ := ctx.Value(sessionRecorderKey{}).(*SessionRecorder)
	return rec
}
