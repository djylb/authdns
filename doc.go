// Package authdns serves immutable, locally hosted DNS zones. It never recurses.
//
// Compile validates a zone off the query path. Server.Publish atomically replaces
// one zone without copying the records of other zones. Records passed to Compile
// and returned by Answer or Records are copied; published state is not exposed.
//
// The zero Config selects the default limits and clock. Construct a Server
// with New or Open. Queries and publications may run concurrently. Callbacks
// may be invoked concurrently and must synchronize their own mutable state.
//
// In all packages a zero option selects its default, unless the option says
// that it must be set. A negative value removes a bound or turns a feature off
// where the option says so. Each option documents which of the two it does.
// Elsewhere a negative value, like a missing required option, is a
// configuration error that matches ErrConfig of the package. Invalid zone
// content matches ErrZone instead.
//
// Dynamic resolvers must return immediately from an already published local view.
// They must not perform network requests. The flatten package provides an explicit
// refresh/cache boundary for apex address aliases. Open adds a transactional
// zone store and signed publications. Handlers for dynamic updates and transfers
// work with servers from both constructors.
package authdns
