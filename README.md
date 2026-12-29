# authdns

**Answer DNS queries for your own domains: run it as a server, or build it into
your Go program and decide every answer in code.**

An authoritative DNS server holds the records of a domain and gives the final
answer for its names. authdns is that server as a command, `authdnsd`, and as a
Go library.

Use it when

- your service gives each customer a name such as `alice.example.com` and
  creates and removes these names itself;
- a home router or `nsupdate` should update its own address in your zone;
- one name should lead to the nearest or the healthy server, for example three
  sites behind `www.example.com`;
- you want to run a signed zone on a few nodes and change it through an API.

It is not for looking up names on the internet: it never asks other servers, so
it cannot be the resolver of a network. If your zone changes twice a year, the
DNS service of your registrar is less work. A public zone needs at least two
servers in different networks, wherever they run.

What sets it apart from a server that reads zone files:

| | Zone files and a reload | authdns |
| --- | --- | --- |
| Changing a zone | The server reads files again | One atomic step; queries see the old zone or the new one, never a mix |
| Answer per client | Fixed, or a plug-in | A Go function, or built-in weights, location, latency and health |
| Two editors at once | The last one wins | The second one gets a conflict and reads again |
| Replacing a DNSSEC key | You wait out the cache times by hand | A guided change that says what it is waiting for |
| Abuse | Often set up separately | Limits for each source prefix are on by default |

Everything needs Go 1.27.

- [Run the server](#run-the-server)
- [Embed it in Go](#embed-it-in-go)

## Run the server

Try it with the sample zone. It listens on local ports only:

```sh
git clone https://github.com/djylb/authdns
cd authdns/cmd/authdnsd
export AUTHDNS_ADMIN_TOKEN="$(openssl rand -hex 32)"
go run . -config authdns.json
```

Ask it from a second terminal:

```sh
dig @127.0.0.1 -p 1053 www.example. A +norecurse
```

For your own domain, change [`authdns.json`](cmd/authdnsd/authdns.json) and
write a zone file like [`example.zone`](cmd/authdnsd/example.zone):

| Field | Meaning |
| --- | --- |
| `dns` | Address for UDP and TCP, such as `192.0.2.53:53` |
| `origin`, `zoneFile` | The zone to import at the first start |
| `database`, `view` | The SQLite file that keeps the zones, and a name for this set of zones in it |
| `admin` | Address of the management API. It must be a loopback address |
| `dot`, `doh`, `doq` | Optional addresses for DNS over TLS, HTTPS and QUIC |
| `certificate`, `privateKeyFile` | PEM files for these three |
| `limits` | Optional query limits |

The zone file is read once, into an empty database. After that the database
counts, and you change zones through the API, without a restart. Use the same
token as the server:

```sh
api=http://127.0.0.1:8053/v1
auth="Authorization: Bearer $AUTHDNS_ADMIN_TOKEN"

# Read the addresses of a name. The ETag header is the version of the zones.
curl -i -H "$auth" "$api/records/example.?name=www.example.&type=A"

# Replace them.
curl -i -X PUT -H "$auth" -H 'If-Match: "1"' \
  --data '{"records": ["www 300 IN A 192.0.2.11"]}' \
  "$api/records/example.?name=www.example.&type=A"
```

Put the ETag you read in `If-Match`. Status 412 means that somebody else was
faster: read again. `/v1/zones/example.` holds the whole zone. The [command's
page](https://pkg.go.dev/github.com/djylb/authdns/cmd/authdnsd) covers limits,
several zones and refused names.

`authdnsd` serves and manages zones. Signing, dynamic updates, transfers to
other servers and answers per client need a program of your own, with the
library.

## Embed it in Go

```sh
go get github.com/djylb/authdns
```

Compile a zone, publish it, answer:

```go
records, err := authdns.ParseZone(strings.NewReader(`
@ 300 IN SOA ns.example.test. hostmaster.example.test. 1 3600 600 86400 30
@ 300 IN NS ns.example.test.
ns 300 IN A 192.0.2.53
www 60 IN A 192.0.2.1
`), "example.test.", authdns.ImportLimits{})
if err != nil {
	panic(err)
}
zone, err := authdns.Compile(authdns.ZoneConfig{Origin: "example.test.", Records: records})
if err != nil {
	panic(err)
}
server := authdns.New(authdns.Config{})
if err = server.Publish(zone); err != nil {
	panic(err)
}
request := new(dns.Msg)
request.SetQuestion("www.example.test.", dns.TypeA)
reply := server.Answer(context.Background(), request, authdns.Client{})
fmt.Println(reply.Authoritative, reply.Answer[0].Header().Name, reply.Answer[0].Header().Ttl)
// Output: true www.example.test. 60
```

To serve the network, call
`server.ListenAndServe(ctx, "192.0.2.53:53", authdns.NetworkOptions{})`. Cancel
the context to stop serving and wait for the call to return. If you pass your
own sockets to `Serve`, it closes them before returning. Publish a changed zone
at any time. Messages and records are the types of
`github.com/miekg/dns`.

`New` keeps zones in memory, for a program that has the records elsewhere. `Open`
keeps them in a store with a history, signs them and lets replicas follow. Three
complete programs to start from:

- [a signed zone in a store, with a replica](transactional_example_test.go)
- [updates and transfers for records your program owns](memory_example_test.go)
- [an address update URL for home routers](ddns/example_test.go)

| You want | Package |
| --- | --- |
| Zones, answers, UDP, TCP and DNS over TLS, updates (RFC 2136) | `authdns` |
| DNS over HTTPS and QUIC | [`encrypted`](https://pkg.go.dev/github.com/djylb/authdns/encrypted) |
| Answers by weight, location, latency and health | [`smart`](https://pkg.go.dev/github.com/djylb/authdns/smart) |
| A domain without `www` that points to another name | [`flatten`](https://pkg.go.dev/github.com/djylb/authdns/flatten) |
| Address updates from home routers over HTTP (dyndns2) | [`ddns`](https://pkg.go.dev/github.com/djylb/authdns/ddns) |
| Signing keys: create, replace, drop in an emergency | [`dnssec`](https://pkg.go.dev/github.com/djylb/authdns/dnssec) |
| Transfers to and from other DNS servers, and catalogs of zones | [`transfer`](https://pkg.go.dev/github.com/djylb/authdns/transfer), [`catalogzone`](https://pkg.go.dev/github.com/djylb/authdns/catalogzone) |
| A check of the delegation before and after a move | [`delegation`](https://pkg.go.dev/github.com/djylb/authdns/delegation) |
| A store in one file | [`boltstore`](https://pkg.go.dev/github.com/djylb/authdns/boltstore) |

These are modules of their own, so you only take the dependencies you use:

| You want | Module |
| --- | --- |
| A store in SQLite | [`sqlite`](https://pkg.go.dev/github.com/djylb/authdns/sqlite) |
| The HTTP management API in your program | [`management`](https://pkg.go.dev/github.com/djylb/authdns/management) |
| Signing keys in a hardware token (not on Windows) | [`pkcs11`](https://pkg.go.dev/github.com/djylb/authdns/pkcs11) |
| Metrics, or a stream of all responses | [`prometheus`](https://pkg.go.dev/github.com/djylb/authdns/prometheus), [`dnstap`](https://pkg.go.dev/github.com/djylb/authdns/dnstap) |

## Good to know

- Raise the serial in the SOA record with every change. Other servers and
  stores refuse a changed zone with the old serial.
- Resolvers keep an answer for its TTL. Lower the TTL before you move a service.
- `Answer` is for trusted calls inside your program. For packets from the
  network use the listeners or `AppendReply`, which apply the limits.
- Listeners verify TSIG on ordinary queries and sign replies with the same key.
  They use transfer keys first, then local update keys for other names.
- By default a source prefix (IPv4 /24, IPv6 /56) gets 200 UDP queries per
  second. Change it with `Config.Limits`, or `SetLimits` while serving.
- A signed zone stops answering when its signatures run out. Keep `RunSigner`
  running on the node that writes the zone.

The [API reference](https://pkg.go.dev/github.com/djylb/authdns) has the rest.

## License

[Apache-2.0](LICENSE)
