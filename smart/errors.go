package smart

// Error is a comparable policy validation error. It can be matched with
// errors.Is, including when a field-specific context wraps it.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

// Validation errors identify rejected input without exposing runtime secrets.
const (
	ErrAlgorithmVersion       Error = "smart algorithm version mismatch"
	ErrResolverAddress        Error = "invalid resolver address"
	ErrECSPrefix              Error = "ECS must be a canonical IPv4 or IPv6 prefix"
	ErrObserverCheckpoint     Error = "invalid observer checkpoint"
	ErrObserverLimits         Error = "invalid observer count or freshness limits"
	ErrReporter               Error = "invalid configured reporter"
	ErrMultipleSelfReporters  Error = "only one self reporter per endpoint"
	ErrDuplicateObserver      Error = "duplicate observer identity"
	ErrObservation            Error = "invalid observation"
	ErrFutureObservation      Error = "observation too far in the future"
	ErrObserverGeneration     Error = "obsolete observer generation"
	ErrConflictingObservation Error = "reordered or conflicting observation"
	ErrUnknownObserver        Error = "unknown observer"
	ErrMergePolicy            Error = "invalid merge policy or clock"
	ErrHealthPolicy           Error = "invalid health policy or backwards clock"
	ErrEvidence               Error = "invalid evidence"
	ErrEvidenceDeadline       Error = "invalid evidence deadline or overflow"
	ErrPolicyLimits           Error = "candidate or rule limit exceeded"
	ErrPolicy                 Error = "invalid answers, minimum or view deadline"
	ErrTTL                    Error = "TTL exceeds DNS limit"
	ErrCandidate              Error = "invalid node ID, weight or candidate deadline"
	ErrMissingTargetID        Error = "runtime target ID is required"
	ErrDuplicateTargetID      Error = "duplicate runtime target ID"
	ErrDuplicateNodeID        Error = "duplicate node ID"
	ErrAddressLimit           Error = "address limit exceeded"
	ErrAddressDeadline        Error = "invalid address health or deadline"
	ErrAddressFamily          Error = "address failed family or basic unicast checks"
	ErrDuplicateAddress       Error = "duplicate address within one node"
	ErrUnknownNode            Error = "region rule references an unknown node"
)
