// Package smart contains deterministic DNS address
// selection and pure health decisions. It does not serve DNS, resolve names,
// download geodata, probe targets, or authorize changes.
//
// Compile belongs on changes to topology, policy or eligibility. The adapter
// atomically publishes one immutable view containing the policy index
// and shared runtime snapshot. A query acquires that view once and uses its
// Selector and RuntimeReader together; health updates can reuse the selector.
// All times are caller-supplied Unix milliseconds on the same validated time
// base; tests use fixed integer epochs and never read a wall clock.
// A zero value grants neither health nor permission to publish an address.
package smart
