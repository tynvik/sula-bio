package bio

import (
	"errors"
	"strings"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

// Standard 1.0 Normative Error Codes (SPEC-1.0 Appendix B).
const (
	// B.1 Format, Canonicalization & Identity
	ErrFormatTooOld           = "E_FORMAT_TOO_OLD"
	ErrFormatTooNew           = "E_FORMAT_TOO_NEW"
	ErrFormatInvalid          = "E_FORMAT_INVALID"
	ErrFormatReadOnlyDowngrad = "E_FORMAT_READONLY_DOWNGRADE"
	ErrFormatReadOnly         = "E_FORMAT_READONLY_DOWNGRADE"
	ErrUnsupportedCrit        = "E_UNSUPPORTED_CRIT"
	ErrUnsupportedCritWrite   = "E_UNSUPPORTED_CRIT_WRITE"
	ErrCanonFloatForbidden    = "E_CANON_FLOAT_FORBIDDEN"
	ErrCanonDuplicateKey      = "E_CANON_DUPLICATE_KEY"
	ErrCanonNonCanonical      = "E_CANON_NONCANONICAL"
	ErrEntityIdentityInvalid  = "E_ENTITY_IDENTITY_INVALID"
	ErrIdentityCopied         = "E_IDENTITY_COPIED"
	ErrEntityChanged          = "E_ENTITY_CHANGED"
	ErrEntityNotFound         = "E_ENTITY_NOT_FOUND"
	ErrEntityAmbiguous        = "E_ENTITY_AMBIGUOUS"
	ErrEntityRequired         = "E_ENTITY_REQUIRED"
	ErrEntityOffline          = "E_ENTITY_OFFLINE"
	ErrEntityReadOnlyRole     = "E_ENTITY_READONLY_ROLE"
	ErrHereAmbiguous          = "E_HERE_AMBIGUOUS"
	ErrTenantIsolation        = "E_TENANT_ISOLATION"

	// B.2 Storage, Locking, Journal & Filesystem
	ErrFSReadOnly         = "E_FS_READONLY"
	ErrFSNoPOSIXPerms     = "E_FS_NO_POSIX_PERMS"
	ErrFSUnsafe           = "E_FS_UNSAFE"
	ErrPermissionMismatch = "E_PERMISSION_MISMATCH"
	ErrLocked             = "E_LOCKED"
	ErrLockLost           = "E_LOCK_LOST"
	ErrCommitUnknown      = "E_COMMIT_UNKNOWN"
	ErrDetachedHead       = "E_DETACHED_HEAD"
	ErrCryptoRNG          = "E_CRYPTO_RNG"

	// B.3 Knowledge Entries, Erasure, Laws & Sessions
	ErrIdempotencyConflict    = "E_IDEMPOTENCY_CONFLICT"
	ErrErased                 = "E_ERASED"
	ErrUnauthorizedPurge      = "E_UNAUTHORIZED_PURGE"
	ErrCorruptEntry           = "E_CORRUPT_ENTRY"
	ErrLawsCorrupt            = "E_LAWS_CORRUPT"
	ErrLawsCycle              = "E_LAWS_CYCLE"
	ErrLawsContested          = "E_LAWS_CONTESTED"
	ErrExpectRev              = "E_EXPECT_REV"
	ErrSessionCorrupt         = "E_SESSION_CORRUPT"
	ErrProposalAlreadyDecided = "E_PROPOSAL_ALREADY_DECIDED"
	ErrInvalidTime            = "E_INVALID_TIME"
	ErrInvalidInput           = "E_INVALID_INPUT"
	ErrInvalidRequest         = "E_INVALID_REQUEST"
	ErrInvalidURI             = "E_INVALID_URI"
	ErrBudget                 = "E_BUDGET"
	ErrCursorMismatch         = "E_CURSOR_MISMATCH"
	ErrSnapshotDrift          = "E_SNAPSHOT_DRIFT"
	ErrInternal               = "E_INTERNAL"

	// B.4 Trust, Guard, Peers & Supply Chain
	ErrBadSignature        = "E_BAD_SIGNATURE"
	ErrKeyRotationInvalid  = "E_KEY_ROTATION_INVALID"
	ErrTrustUnapproved     = "E_TRUST_UNAPPROVED"
	ErrProvenance          = "E_PROVENANCE"
	ErrPeerReadOnly        = "E_PEER_READONLY"
	ErrPeerUnauthorized    = "E_PEER_UNAUTHORIZED"
	ErrPeerScopeDenied     = "E_PEER_SCOPE_DENIED"
	ErrReadOnlyCrossEntity = "E_READONLY_CROSS_ENTITY"
	ErrProfileForbidden   = "E_PROFILE_FORBIDDEN"
	ErrGuardChoice        = "E_GUARD_CHOICE"
	ErrGuardForbidden     = "E_GUARD_FORBIDDEN"
	ErrGuardQuota         = "E_GUARD_QUOTA"
	ErrGuardSchema        = "E_GUARD_SCHEMA"
	ErrGuardStale         = "E_GUARD_STALE"
	ErrInsecureUpgradeURL = "E_INSECURE_UPGRADE_URL"
	ErrInvalidManifest    = "E_INVALID_MANIFEST"
	ErrChecksumMismatch   = "E_CHECKSUM_MISMATCH"
	ErrVerifyBinaryFailed = "E_VERIFY_BINARY_FAILED"
	ErrUpgradeFetch       = "E_UPGRADE_FETCH"
	ErrUpgradeInstall     = "E_UPGRADE_INSTALL"
	ErrUnsupportedPlatform = "E_UNSUPPORTED_PLATFORM"
)

// Standard 1.0 Non-Fatal Diagnostic Warning Codes (SPEC-1.0 Appendix B.5).
const (
	WarnInvisibleUnicode     = "W_INVISIBLE_UNICODE"
	WarnDanglingRef          = "W_DANGLING_REF"
	WarnLawsDanglingParent   = "W_LAWS_DANGLING_PARENT"
	WarnJournalUnpublished   = "W_JOURNAL_UNPUBLISHED"
	WarnForgedOrForeign      = "W_FORGED_OR_FOREIGN"
	WarnFSNoPOSIXPerms       = "W_FS_NO_POSIX_PERMS"
	WarnPurgeInGitHistory    = "W_PURGE_IN_GIT_HISTORY"
	WarnCaptureHealth        = "W_CAPTURE_HEALTH"
	WarnConflictCopyDetected = "W_CONFLICT_COPY_DETECTED"
)

type Error struct {
	OK      bool           `json:"ok"`
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Detail  map[string]any `json:"detail,omitempty"`
}

func (e *Error) Error() string         { return e.Code + ": " + e.Message }
func fail(code, message string) *Error { return &Error{Code: code, Message: message} }
func detail(code, message, key string, value any) *Error {
	e := fail(code, message)
	e.Detail = map[string]any{key: value}
	return e
}

func sanitizeErrorPayload(e *Error) *Error {
	if e == nil {
		return nil
	}
	cp := *e
	if cp.Message != "" {
		cp.Message = redact.Redact(cp.Message).Text
	}
	if len(cp.Detail) > 0 {
		det := make(map[string]any, len(cp.Detail))
		for k, v := range cp.Detail {
			switch tv := v.(type) {
			case string:
				det[k] = redact.Redact(tv).Text
			case []string:
				out := make([]string, len(tv))
				for i, s := range tv {
					out[i] = redact.Redact(s).Text
				}
				det[k] = out
			default:
				det[k] = v
			}
		}
		cp.Detail = det
	}
	return &cp
}

func ErrorPayload(err error) *Error {
	if err == nil {
		return &Error{OK: true}
	}
	var bioErr *Error
	if errors.As(err, &bioErr) {
		return sanitizeErrorPayload(bioErr)
	}
	var commit *store.CommitUnknownError
	if errors.As(err, &commit) {
		return sanitizeErrorPayload(&Error{Code: ErrCommitUnknown, Message: "Retry with the same operation key", Detail: map[string]any{
			"entity_id": commit.EntityID, "op_key": commit.OpKey, "path": commit.Path,
		}})
	}
	var detached *store.DetachedHeadError
	if errors.As(err, &detached) {
		det := map[string]any{
			"status": detached.Status,
			"reason": detached.Reason,
		}
		if detached.RelPath != "" {
			det["rel_path"] = detached.RelPath
		}
		if detached.Seal != "" {
			det["seal"] = detached.Seal
		}
		if detached.JournalFile != "" {
			det["journal_file"] = detached.JournalFile
		}
		if detached.ShortSHA != "" {
			det["short_sha"] = detached.ShortSHA
		}
		if detached.InProgressOp != "" {
			det["in_progress_op"] = detached.InProgressOp
		}
		return sanitizeErrorPayload(&Error{Code: ErrDetachedHead, Message: detached.Error(), Detail: det})
	}
	var storeErr *store.Error
	if errors.As(err, &storeErr) {
		return sanitizeErrorPayload(fail(storeErr.Code, storeErr.Message))
	}
	msg := err.Error()
	if code, message, ok := strings.Cut(msg, ": "); ok && strings.HasPrefix(code, "E_") {
		return sanitizeErrorPayload(fail(code, message))
	}
	return sanitizeErrorPayload(fail(ErrInvalidRequest, msg))
}
