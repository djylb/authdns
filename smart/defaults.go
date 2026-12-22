package smart

// Recommended defaults shared by policy builders and their control plane.
// Every deadline in this package is in Unix milliseconds.
const (
	DefaultAnswers               = 2
	DefaultMinActive             = 1
	DefaultTTLSeconds     uint32 = 60
	DefaultLastGoodMillis int64  = 300_000
)

// DefaultConfig returns the recommended address-selection policy. The caller
// supplies the publication deadline and the eligible candidates. Runtime
// data is required so stale compile-time observations cannot be substituted.
func DefaultConfig(validUntil int64) Config {
	return Config{
		ValidUntil:     validUntil,
		TTLSeconds:     DefaultTTLSeconds,
		Answers:        DefaultAnswers,
		MinActive:      DefaultMinActive,
		AllowLastGood:  true,
		RequireRuntime: true,
	}
}
