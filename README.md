# authdns

Embed an authoritative DNS server in Go or run a persistent zone with the
standalone `authdnsd` command.

Publish a whole zone in one operation while queries keep using the previous
snapshot. Serve the same records everywhere, or choose answers from local
health, location and latency data. Sign answers at the edge or distribute
a signed zone to read replicas.

Requires Go 1.27 or later.

## Run a zone

From a fresh checkout, use a POSIX shell with Go and OpenSSL on your path.
The sample configuration uses loopback ports 1053 for DNS and 8053 for
management. The command generates a fresh management credential for this run.

```sh
cd cmd/authdnsd
export AUTHDNS_ADMIN_TOKEN="$(openssl rand -hex 32)"
go run . -config authdns.json
```

For subsequent starts in the same shell, repeat only the last two commands.
In a second terminal, run this from the repository root with `dig` and `jq`.
Look for the `aa` flag and the SOA record in the answer.

```sh
config=cmd/authdnsd/authdns.json
dig @"$(jq -r '.dns | split(":")[0]' "$config")" -p 1053 "$(jq -r .origin "$config")" SOA +norecurse
```

The first start imports [the sample zone](cmd/authdnsd/example.zone).
Subsequent starts read the committed SQLite state. To edit a live zone,
authenticate with the generated bearer credential, read the zone at
`/v1/zones/{origin}` and send its quoted ETag in `If-Match` with your PUT.
Advance the SOA serial when replacing the zone. A 412 response means you
should read the latest version and review the edit again. Preserve
`maxAliasHops` and `validUntil` if you want to keep the existing policy. To
refuse a name and everything below it, PUT `{"refused": true}` at its origin.

Change the query limits without a restart by reading `/v1/limits` and sending
the edited document back in the same way. The stored limits replace the
`limits` object of the configuration file, also after a restart, until you
DELETE them. For example, this allows 500 queries per second from each source
prefix and 20 equal responses:

```json
{"queries": {"perPrefix": 500}, "responses": {"responses": 20}}
```

For `/v1/catalogs/{origin}`, PUT the full records returned by GET or supply
authority records and a `members` array. Each member's `Groups` field has one
array per TXT record. For example, `[["blue"], ["west", "edge"]]` encodes
two groups. The second group contains two character strings.

The command serves and manages zones. Embed the library to add transfers,
notifications, dynamic updates, signing or routing.

For encrypted listeners, set `certificate` and `privateKeyFile` in
[the configuration](cmd/authdnsd/authdns.json), then choose one or more of
`dot`, `doh` and `doq`. Relative paths start at the working directory.

Use authenticated `GET /v1/status` to compare `revision` and
`algorithmVersion` across nodes. Its `limited` object counts the queries over
each limit. Include `algorithmVersion` in health reports.
An explicit mismatch returns HTTP 409 with both versions. Readers of shared
health images can match `smart.ErrAlgorithmVersion` with `errors.Is`.
Coordinate upgrades before enabling shared routing decisions.

## Embed in Go

In your application module, run `go get github.com/djylb/authdns`.
This program reads a zone from standard input and answers an SOA query
in memory. Pass the zone origin as its only argument.

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/djylb/authdns"
	"github.com/miekg/dns"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("expected a zone origin")
	}
	origin := dns.Fqdn(os.Args[1])
	records, err := authdns.ParseZone(os.Stdin, origin, authdns.ImportLimits{})
	if err != nil {
		log.Fatal(err)
	}
	zone, err := authdns.Compile(authdns.ZoneConfig{Origin: origin, Records: records})
	if err != nil {
		log.Fatal(err)
	}
	server := authdns.New(authdns.Config{})
	if err := server.Publish(zone); err != nil {
		log.Fatal(err)
	}
	query := new(dns.Msg).SetQuestion(origin, dns.TypeSOA)
	fmt.Println(server.Answer(context.Background(), query, authdns.Client{}))
}
```

Use `Answer` for trusted in-process queries. For network traffic,
`ListenAndServe` starts UDP and TCP together. Use `Serve` for sockets you
already opened or `AppendReply` for a packet loop that supplies the peer address.

Set `Client.Transport` to `UDP` (the zero value), `TCP`, `DoT`, `DoH` or
`DoQ`. `IsStream` selects the message budget. `IsEncrypted` controls padding.
`AppendReply` accepts overlapping slices, including `packet[:0]` as the
destination. Use a dedicated address for injected packet sockets. A wildcard
UDP listener needs a native UDP socket with destination and interface control
messages so that replies leave from the address queried.

Reserve port 853 for encrypted DNS and port 53 for plaintext DNS. Use
`ServeTLS` for DoT. Peers may agree on alternative ports. With a custom
listener whose address hides the port, enforce the port rules at bind time.
Use `errors.Is(err, authdns.ErrConfig)` to diagnose configuration errors.

A zero option selects its default unless the option says that it must be set.
A negative value removes a bound or turns a feature off, as the option says,
and is a configuration error elsewhere.

## Capabilities

| Area | Library features |
| --- | --- |
| Zones | Master files, wildcards, delegations, CNAME and DNAME, apex flattening that survives an unreachable target, ZONEMD, refused names |
| Transports | UDP, TCP, DNS over TLS, HTTPS and QUIC |
| Traffic policy | EDNS Client Subnet, DNS Cookies, per-prefix budgets and response rate limiting, all adjustable while serving |
| Routing | Weighted answers, geographic rules, latency, health checks supplied by the application, failover and answers without health evidence |
| DNSSEC | Online signing, separate key-signing key holder, verified signed imports, guided key changes, emergency key removal, CDS and CDNSKEY, NSEC and NSEC3 with opt-out |
| Replication | AXFR, IXFR and NOTIFY with TSIG or trusted sources, catalog zones and revisioned snapshots |
| Updates | RFC 2136 with TSIG or SIG(0), rules per name or subtree, dyndns2 over HTTP and transactional commits |
| Operations | Independent views, readiness checks, an HTTP management API, counters, metrics and bounded query logging |

### Publish across nodes

For a shared store, open one writer and read replicas with `authdns.Open`.
Commit against the revision you read. On `ErrRevision`, sync and reconsider
the edit. Call `Sync` on replicas after each change notification.
[The transactional example](transactional_example_test.go) shows a writer
and a replica that verifies the signed image using a public trust anchor.

For DNS secondaries, serve `TransferView` through `transfer.Config.Current`,
install the handler in `NetworkOptions.Transfers` and call `Server.Notify`
after a change. A server created with `New` offers the zones compiled with
`ZoneConfig.Transfer` and keeps a bounded IXFR history in memory. Advance the
SOA serial whenever the records or the signing keys change. Otherwise the
publication fails with `transfer.ErrSerial`. A dynamic RRset needs a static default of
the same name and type. Secondaries receive that default. For an asker without
records of the type, set `DynamicAnswer.NoData` and `Scope`. An unsigned zone
then answers NODATA. A signed zone cannot deny a declared type and answers
SERVFAIL, as every zone does for an empty answer without `NoData`. Capture a single
immutable view with `Config.Capture` to keep dynamic answers consistent
through a CNAME chain.

SQLite and bbolt update the live checkpoint and journal in one transaction.
Set `Store.Retention` before serving to choose the number of recent revisions
to keep (default 64). Cold starts and readers behind the retained window use
the checkpoint. After a checkpoint load, a missing IXFR base triggers AXFR.
Keep an independent audit archive if you need a permanent history.

Run `Secondary.Run` for every secondary zone and bind `Secondary.Notify` to
`transfer.Config.OnNotify`. A notification is acknowledged at once and wakes
the running service, which refreshes the zone. If an incremental transfer
cannot be used, the fetcher requests the full zone once. An unchanged IXFR
response or an identical full transfer renews the lease. Different content at
the same serial returns `transfer.ErrSerialConflict`. Signatures outside their
validity stop answers at once, but an older serial is refused until SOA EXPIRE.
After the lease has expired, the next refresh takes the full zone with any
serial, for example from a primary that was restored from a backup. Before
closing the store, cancel the service context and wait until every `Run` and
`Refresh` call has returned. `WaitRefresh` reports the result of the last
refresh and does not wait for error callbacks.

Set `transfer.Limits` on the handler and `transfer.FetchLimits` on the fetcher
for concurrent operations, transfer size, record count and duration. Before
the first message, the handler compares the complete DNS messages of an
incremental and a full answer and sends the smaller one that fits the limits.
For catalog consumers, persist
`Consumer.Checkpoint()` with the corresponding catalog snapshots. Use
`catalogzone.Restore` to resume pending ownership changes.

### Refuse names inside a zone

Set only `Origin` and `Refused` in a `ZoneConfig` to answer REFUSED for a name
and everything below it. It overrides wildcards, records and delegations of
the enclosing zone. A zone with a more specific origin still answers, and a
DS query for such a signed zone gets its delegation or the proof that none
exists. Compile
and publish it like any zone, or pass it to `Commit` on a transactional
server, which stores and replicates it. Publish a normal zone or remove the
origin to end it. `Server.Zones` lists refused names with the zones.

If the enclosing zone is signed, keep a delegation (NS) at the refused name.
Resolvers may otherwise answer for it from cached denial records or a cached
wildcard of the enclosing zone, without asking this server.

### Authenticate updates

Install the result of `NewUpdateHandler` in `NetworkOptions.Updates`. It
verifies a request, asks `UpdatePolicy.Authorize` and then calls
`UpdateConfig.Commit`. `AuthorizeRules` builds an authorizer from rules that
bind a key, source prefix and zone to a name, with `Below` for its whole
subtree. With `Open`, pass `Server.CommitUpdate` as the commit. With `New`,
apply the request to your own records with `UpdateRequest.Check` and `Apply`.
[The memory example](memory_example_test.go) shows both updates and transfers.

Updates, notifications and transfers run beside the queries and share the
slots of `Limits.Services`, of which `Limits.ReservedServices` stay free for
updates and notifications, so that transfers cannot hold them all. DNS over
QUIC also has its own connection and stream limits. An update or notification
has `NetworkOptions.ServiceTimeout` to finish, 5 seconds by default.
`UpdateRequest.Check` tests prerequisites against the published records,
including generated ones, and `Apply` edits your input records. A handler
that acts on the source address can require `Client.Verified`, which is true on
streams and for a UDP packet with a valid cookie. Clients such as `nsupdate -v`
use TCP. An update without a net effect changes neither records nor serial.

Each `tsig.Key` fixes one algorithm. Secrets shorter than 32 octets need
`AllowShort`. Use `PublicKeys` for SIG(0) and choose key names that differ
from the TSIG keys. Set `ResponseKey` to a server KEY and signing handle for
signed SIG(0) responses. Verify the transaction using the exact request
bytes. Assemble any EDNS options before signing a request.

Replace keys, rules and peers at any time with the `SetPolicy` method of the
update and transfer handlers. Requests in progress finish under the policy
they started with. For a secondary that cannot sign, set `Peer.SourceOnly`
and a narrow prefix. For a primary that cannot, set `Target.Unsigned`.

To send updates to another server, use `transfer.Requester`. It signs a
`dns.Msg`, exchanges it over TCP and verifies the answer.

The last accepted addition sets the TTL for its entire RRset. Automatic SOA
increments skip zero on wraparound.

### Change keys

`dnssec.State` leads a zone through signing, key replacement, a new algorithm
or a return to unsigned answers without a validation gap. Start with `Change`
or `Disable`. After each new `Step`, store the state, give every answering
server the result of `SignerKeys` and `Signals`, and bring the parent to
`ParentDS`. Call `Advance` with the lowest and the highest step that the servers
publish and the DS records of each parent server. Mark a parent server that did
not answer as unknown: it neither confirms nor refutes anything. A known server
that differs ends a confirmation at once, and a confirmation lapses unless all
servers are seen again within one DS TTL. A DS record with an unknown digest
type, or one that names a key which is not a key-signing key, confirms nothing
and holds back every withdrawal until the parent has dropped it. `Wait` tells
what is missing. Pass its `Until` as `Config.NextChange` to have `RefreshAt`
include it. `Advance` and `Exposure` return `ErrConfig` for a negative `Timing`.

Each publication has one `AppliedAt`, the first observation that every server
publishes that step. A phase change alone keeps that time. A key set can stay
cached for the DNSKEY TTL from the keys. When old data or signatures matter,
the wait from `AppliedAt` covers the larger of that TTL and `Timing.MaxTTL`,
including negative answers. A DS withdrawal waits from confirmation by all
parent servers for the largest configured or observed DS TTL.

Report TTL increases before serving longer-lived answers. Lowering a TTL
cannot shorten a wait already in progress. The next step still has to cover
the longest-lived answers served by the previous one, including a DNSKEY
set cached across an unsigned interval. A longer data or DS TTL can extend
a pending cache wait. Once `Advance` records that the wait has ended, a
TTL increase cannot reopen it. Store the result of every `Advance`, even
when `Step` stays the same.

Set `Observation.Now` to the time at which the answers were collected.
Observations may arrive late, twice and in any order: one that is older than
the newest can end a confirmation and starts none. Parent answers start a
confirmation only when every answering server publishes the current step.
While a server lags, a complete parent observation still tells `Exposure`
whether the parent was seen recently. It cannot start or finish a withdrawal
confirmation.

Whenever the observer's clock is corrected, in either direction, increase
`Observation.Epoch`, which restarts all waits. After a gap longer than every
cache lifetime, the next observation also restarts outstanding waits. Obtain
fresh observations from all servers after downtime.

Once no server publishes an older request, the state relies on the parent not
to return to one. RFC 7344 section 6.2 obliges a parent that follows CDS or
CDNSKEY to keep an old RRset, for example from a cache, from replacing a newer
one, and no wait in the zone can stand in for that. If your parent does not
check this, set its DS records by hand and publish no `Signals`.

If secondaries transfer the zone, publish each step with a new SOA serial. A
secondary publishes the step once it serves that serial.

Use `State.Adopt` with the published keys and the DS records at the parent to
take over a zone that is already signed, or after restoring a state from a
backup, also when no server signs any more. `Advance` answers `WaitAdopt` and
`Drop` returns `ErrOutdated` when a server publishes a later step than the
state. `Adopt` always takes a new step. It cannot see the past of the keys, so
it assumes that each of them may have signed data, may be missing from cached
key sets and may have had a DS record. `Takeover.Behind` counts the steps that
the servers published after the adopted state. Keys that `Drop` removed during
those steps are no longer on record: keep them out of use yourself until the
`MisuseUntil` that `Drop` returned.

The only accepted state format is version 3. On `dnssec.ErrFormat`, adopt
the zone from the zero `State`. When adopting, include the lifetimes of
answers still in circulation in `Timing`, including any older DNSKEY sets
in `MaxTTL` and older DS records in `DSTTL`.

`Adopt` returns `ErrKey` when a server still publishes a key that the state
records as dropped. Usually that server is behind the step which removed the
key: let it catch up with the others or stop it, then adopt again. If every
server publishes the key, an earlier takeover without the record has brought
it back. Then note the `Exposure` of the state, adopt the zone from the zero
`State`, which forgets all dropped keys, and drop the key again.

If somebody else may hold a key, call `State.Drop` in any phase. The key stops
signing and leaves the key set in the next step, and its successor takes over
at once. The returned `Exposure` tells until when correct answers may fail
validation, whether the parent has to change its DS records first or as well,
and until when the old key can still be misused. `State.Exposure` updates the
answer as servers and the parent follow. A change in progress continues with
the successor.

The management module can keep this state. Set `Options.Signing`, then GET or
POST `/v1/signing/{origin}`. A POST contains one of these, with public keys only:

- `change` with the complete list of wanted keys, each a `dnskey` record and a
  `role` of `combined`, `key-signing` or `zone-signing`
- `disable` set to true
- `drop` with the `dnskey` of each compromised key and its `successor`, best
  together with an `observation`
- `adopt` with all published keys and their present roles, including `standby`,
  or an empty list for a zone that is no longer signed, together with an
  `observation`. The answer has `behind`
- `observation` alone to advance the change: the lowest step as `applied`, the
  highest as `latest`, for each `parent` server its `ds` records and whether
  they are `known`, the time `at` which this was collected, and the `epoch`
  of the observer's clock

An `at` more than one minute ahead of the service's own clock is answered with
400. The newest `at` is the present for all waits, so a wrong time in the
future would end them early and make every correct report late until that time
has come. One minute is far more than synchronized clocks differ. Once a report
had an `epoch`, send the current one with every report: one without it counts
as epoch 0, can end a confirmation and starts none, so the change stops
advancing until reports carry the epoch again.

The answer shows the step, the keys, the DS records for the parent and, where
they apply, the wait and the exposure. `SigningOptions.Changed` tells your
application about each new step. Load the state with `management.SigningState`
in `DatabaseOptions.Policy` and open the private keys there. Publish the step with
`Commit` when signing starts or ends, and with `Resign` in between.

To keep the key-signing key off the answering servers, call `SignKeySet`
where it is held and pass the records as `Config.SignedKeys`. The servers then
hold only zone-signing keys. Deliver a renewed set before the `RefreshAt` of
the old one. A set can be loaded before its signatures are valid. The zone is
answered, transferred and reported ready only inside their validity and with
SERVFAIL outside, so a server that was cut off for longer cannot hold up a key
change. The same holds for a zone from `CompileSigned`.

### Keep signatures fresh

Publish the DS records returned by `Signer.DS` at the parent, or those of
`State.ParentDS` while `dnssec.State` leads a key change: `Signer.DS` names
every key-signing key, also one that the parent must not hold yet. Keep private
signing handles outside the zone. On a transactional writer, use `RunSigner`
to refresh signatures and advance the serial. It returns `dnssec.ErrConfig`
when a deadline is still due after signing, for example a `NextChange` in the
past: change the policy or renew the external key set, then start it again. For manual publication,
distribute the complete `ExportSnapshot` image before `RefreshAt`, allowing
time for retries. Renewing a signature on a query only updates the local cache.

Use `dnssec.ZoneSigner` for online answers and `dnssec.Publisher` for
scheduled exports. `dnssec.RRSigner` is the signing operation alone.
`CompileSigned` infers the denial mode and verifies the supplied NSEC or
NSEC3 chain, including the external salt, iterations and opt-out intervals.
For direct chain construction, call `dnssec.Prepare(origin, records, mode)`
and read `DenialRecords()`. Local NSEC3 generation uses zero extra iterations
and an empty salt. Use opt-out only when omitting insecure delegations is
appropriate. The denial TTL is the smaller of the SOA TTL and MINIMUM.

Transactional writers retain editable inputs separately from signed images.
An expired zone stops answering and transferring while other zones remain
available. Start `RunSigner` or call `Resign` on the writer, then `Sync` on
replicas. Keep the trust anchors needed to verify stored publications.

A signer is the only source of apex CDS and CDNSKEY: pass them as
`dnssec.Config.Signals` or let `dnssec.State` publish them. A signed zone
refuses them in its input, and a dynamic update that names them or the
generated ZONEMD is answered REFUSED.

Earlier versions accepted these records in the input of a signed zone. When
you upgrade a transactional writer, remove them from every signed zone: take
the records of `ZoneInput`, leave out the apex CDS and CDNSKEY, advance the SOA
serial and `Commit`, or delete both RRsets with a dynamic update. Until then
the zone answers with its present signatures, but `Resign`, `RunSigner` and
every other update return `ErrSignalInput`, and the zone stops answering when
its signatures run out. `RunSigner` reports this when it starts, and an
update is answered SERVFAIL. Nothing is removed for you: pass the records you
still want as `Signals`.

Choose one owner for apex ZONEMD. Set `SigningPolicy.ZoneMD` for automatic
digests and omit ZONEMD from the input. This also covers re-signing and
dynamic updates. For unsigned zones or complete pre-signed imports, you can
supply matching digests manually on every publication, including serial
changes. Publication checks all supported digests. The standalone
`VerifyZoneDigest` check succeeds if any supported, unique digest matches.

### Limit query traffic

`Config.Limits` bounds UDP queries and response bytes for the server and for
each source prefix. `Config.RRL` additionally bounds equal responses and is off
until you set `Responses`. Replace them on a running server with `SetLimits` and
`SetRRL`. A negative value removes a limit; for `Slip` and the reserved
service slots it turns the feature off. If your transport already limits
queries, set `QueriesPerSecond`, `PerPrefix` and `BytesPerSecond` to -1, which
also skips the accounting.

Once `Limits.Prefixes` prefixes have been counted within a second, further
ones share a common bucket. Every second query over a limit gets an empty
truncated response, so that resolvers can retry over TCP. Change this with
`Slip`. `Stats().Limited` counts by the limit that was exceeded.

`Limits` also bounds open TCP connections and running services, which are
updates, notifications and transfers, in total and for each source prefix. Set
`Connections`, `ConnectionsPerPrefix`, `Services` and `ServicesPerPrefix`.

### Keep answering without health evidence

By default a selection returns no address when all targets are down or their
evidence has expired. Set `smart.Config.AllowUnhealthy` to return the
addresses that still qualify by eligibility, weight and publication deadline.
IPv4 and IPv6 are judged separately. `Answer.Basis` names the evidence used:
healthy, last-good, unverified or unhealthy. Every finding, good or bad,
expires at `FreshUntil`; after that the target has no evidence and is not
considered down. A server that has not received a health image yet is in the
same state. `Explain` gives the evidence level and the reason for each node that
was not returned.

With several observers, each report counts once towards a failure or a
recovery, however often other observers report in between. A failure that
independent observers confirmed, also after the node itself reported it, needs
independent evidence to recover. Store `HealthState` with its `Consumed` field.

### Follow an alias target

`flatten.Cache` resolves an apex alias outside the query path. Set `MaxStale`
to keep the former addresses while the target cannot be looked up. IPv4 and IPv6
are looked up at the same time and installed as each answer arrives: each has
its own `RefreshedAt`, deadlines, `State` and `Err`, and a slow or failing
family neither delays nor shortens the result of the other. The resolver must
allow one lookup per family at a time. Results past their expiry are marked
`Stale`; a negative answer is never kept beyond its expiry. Default records use
`DefaultTTL`, so `Changed` is set only when the usable addresses or states
differ at the moment of installation. When the
target answers that it has no address of a family, the family has the state
`Negative` and `Resolve` returns `flatten.ErrNegative`. Withdraw the record type
in the zone, or serve its published default from a wrapping resolver.
`Unavailable` is no reason to withdraw a type.

### Accept address updates over HTTP

`ddns.NewHandler` implements dyndns2 at `/nic/update` and `/v3/update`. It calls
your function once per request with all valid host names, if there is at least
one, and writes one result line for each name sent. `Options.Observe` sees the
outcome of every request. The function authorizes the credential and commits.
A malformed name or address only affects its own line. All address parameters
of one kind that are present must be well formed, also when another one
decides; a parameter for one name replaces the general one for that name.

- IPv4 comes from `myip`, `myipv4` or `ip`, and IPv6 from `myipv6`, `ipv6`, `myip`
  or `ip`, in this order. Lists may mix families in `myip` and `ip`. A network
  such as `2001:db8::/56` replaces only the network part.
- `myipv4:nas.example.com=192.0.2.4` overrides the general value for one name.
- Each family is reported as `Absent`, `Blank`, `Empty`, `Preserve` or `Set`. The
  comments of these states recommend a reading. A plain `myipv6=` can mean a
  deletion or a router without IPv6, and the request does not tell which.
- `Request.SenderAddress` tells when to use the sender's address. Behind a
  proxy, supply it and the encryption state through `Options.Client`.
- `offline=YES` sets `Request.Offline`. Obsolete and unknown parameters are
  ignored.
- Set `ParameterCredentials` for clients that can only send `username` and
  `password` in the URL. Keep these query strings out of access logs.
- `Options.Observe` receives every outcome, including rejected requests with a
  `RequestError` that names the reason. It never contains the secret.

### Size a routing policy

Set `smart.Config.Limits` to override the defaults of 4,096 candidates,
4,096 rules, 256 addresses per endpoint, 4,096 answers and a maximum
weight of 1,000,000. Small selections reuse inline storage. Larger plans
use slices. Read results with `Answer.Choices()` and diagnostics with
`Mask.Contains`. `Query.RuleWords` extends `MatchedRules` from rule 64.

Set `ZoneConfig.MaxAliasHops` to change the default of 16 and
`Config.MaxDynamicRecords` to bound a resolver result. A response must fit
the DNS message size after signatures. Oversized required data produces
SERVFAIL. The first dynamic lookup calls `Capture` once for the query.
Static queries skip it.

## Modules

| Module | Use |
| --- | --- |
| [authdns](https://pkg.go.dev/github.com/djylb/authdns) | Server, DNSSEC, routing, transfers and transactional storage |
| [cmd/authdnsd](cmd/authdnsd) | Standalone server with a persistent zone store |
| [management](management) | HTTP API for zones, refused names, RRsets, catalogs, limits, key changes, key references and health |
| [sqlite](sqlite) | SQLite storage for zones, registry entries and health |
| [pkcs11](pkcs11) | External signing keys through PKCS#11, except on Windows |
| [prometheus](prometheus) | Metrics collector |
| [dnstap](dnstap) | Authoritative response events over Frame Streams |
| [benchcmp](benchcmp) | DNS message codec benchmarks and wire equivalence tests |

## Performance

Static A and AAAA hits take **0 heap allocations per query** in the
in-memory `AppendReply` test with a reused output buffer. The test checks
18- and 255-octet wire names, including mixed case, over 1,000 calls per
case. It compares the reply bytes with the general path.

Run the allocation check and compare execution times from the repository
root in module mode. These measurements exclude zone compilation and network I/O.

```sh
GOWORK=off go test -v -run '^TestFastMaximumNameNoAllocation$' .
GOWORK=off go test -run '^$' -bench '^BenchmarkQuery/(StaticFast|StaticFastAAAA|StaticGeneral)$' -benchmem -benchtime=20000x -count=3 .
```

## License

[Apache License 2.0](LICENSE) · [Notice](NOTICE)
