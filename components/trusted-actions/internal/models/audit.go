package models

import (
	"time"

	"github.com/google/uuid"

	"github.com/openshift-online/rosa-trusted-actions/internal/openapi"
)

type AuditEntry struct {
	ID         uuid.UUID
	Timestamp  time.Time
	Method     string
	Path       string
	Username   string
	StatusCode int
	// Generic marks a request to an action-independent endpoint. Unmarked
	// actionless records are never returned by role-filtered audit lists.
	Generic            bool
	Action             *string
	ExecutionID        *string
	AuditReferenceLink *string
	ApprovalState      *string
	TargetCluster      *string
}

func (a *AuditEntry) ToOpenAPI() openapi.AuditEntry {
	return openapi.AuditEntry{
		Id:                 a.ID,
		Timestamp:          a.Timestamp,
		Method:             openapi.AuditEntryMethod(a.Method),
		Path:               a.Path,
		Username:           a.Username,
		StatusCode:         a.StatusCode,
		Action:             a.Action,
		ExecutionId:        a.ExecutionID,
		AuditReferenceLink: a.AuditReferenceLink,
		ApprovalState:      a.ApprovalState,
		TargetCluster:      a.TargetCluster,
	}
}
