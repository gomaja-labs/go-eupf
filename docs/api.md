# eUPF API Documentation

In addition to prometheus metrics (served on a separate `metrics_address` port, see the [metrics guide](metrics.md)) the eUPF API provides a set of endpoints for monitoring and managing the User Plane Function (UPF): health check, XDP/packet/route statistics, configuration display and runtime editing, uplink/downlink PDR maps, QER and FAR maps, PFCP associations and sessions, and subscriber tracing. This API is built with the Gin Web Framework and provides a Swagger API documentation for easy exploration and testing.

## List requests

GET requests to `pfcp_sessions`, `pfcp_associations`, `pfcp_associations/full`,
`qer_map` and `subscriber_trace` accept `limit` (1–1000, default 100) and
`offset` (nonnegative, default 0). The response body keeps its original shape.
When `X-Next-Offset` is present, repeat the request with that offset and the
same filters. The CLI follows this header automatically. Pages reflect live
state, so additions or removals between requests can shift offsets.

Sessions are ordered by interface, peer and local SEID. All supplied filters
must match the same session, even when the UE address and TEID come from
different PDRs. `ip` accepts a UE address or CIDR prefix. An IPv6 address
matches its assigned prefix, and CIDR filters match overlapping prefixes.
`teid` must be a decimal integer from 1 through 4294967295. Invalid or repeated
filters, unsupported keys (including `seid`), empty values and malformed query
strings return HTTP 400. IPv4-mapped addresses and prefixes within the mapped
range use IPv4 matching. For example, `::ffff:192.0.2.2/128` matches `192.0.2.2/32`.

Each peer maintains an ordered index of session IDs. An unfiltered page can
skip whole peers and seek to its first ID. A scan follows the IDs present when
it began, releasing the state lock every 64 entries. It skips deleted sessions
and reads each remaining session when it reaches that ID. A concurrent change
to membership uses a copy-on-write index. Only page rows and one lookahead
row are copied. Trace listing still sorts all matching records before slicing
a page.

Both association views include `ID`, `Addr` and `interface` (`n4`, `Sxa` or `Sxb`).
The brief array counts one row per association. The full object retains the peer
key, using `interface/peer` when more than one interface has the same peer.
Each session or empty association consumes one row in the full view. Merge
the `Sessions` objects by peer key across pages. QER rows use ascending slot IDs.

## Endpoints

Method | URL                    | Description                                                            | Example
------ | ---------------------- | ---------------------------------------------------------------------- | ----------------------
`GET`  | `/api/v1/health`       | Health check (liveness probe). Returns the JSON string `"OK"`                            | `/api/v1/health`
`GET`  | `/api/v1/xdp_stats`    | Displays the XDP statistics. Returns an object of `XdpStats`           | `/api/v1/xdp_stats`
`GET`  | `/api/v1/packet_stats` | Displays the PACKET statistics. Returns an object of `PacketStats`     | `/api/v1/packet_stats`
`GET`  | `/api/v1/route_stats`  | Displays FIB route lookup statistics. Returns an object of `RouteStats` | `/api/v1/route_stats`

### - QER map

Method | URL                    | Description                                                                | Example
------ | ---------------------- | -------------------------------------------------------------------------- | -------------------
`GET`  | `/api/v1/qer_map`      | Lists the QER map content. Returns a list of `QerMapElement`               | `/api/v1/qer_map`
`GET`  | `/api/v1/qer_map/{id}` | Get QER map element by id. Returns an object of `QerMapElement`            | `/api/v1/qer_map/1`
`PUT`  | `/api/v1/qer_map/{id}` | Set values for QER map element by id. Returns an object of `QerMapElement` | `/api/v1/qer_map/1`

[PUT] Example request body:

```json
{
  "id":0,
  "gate_status_ul": 0,
  "gate_status_dl": 0,
  "qfi": 0,
  "max_bitrate_ul": 200000000,
  "max_bitrate_dl": 100000000
}
```

### - Config

See [address-edit derivation and persistence](advertised-addresses.md#rest-edits-and-restart-behaviour)
and [data-plane restart requirements](dataplane-settings.md) before editing these sections.

Method | URL                                  | Description                                                               | Example
------ | ------------------------------------ | ------------------------------------------------------------------------- | ------------------------------------
`GET`  | `/api/v1/config`                     | Displays the configuration. Returns an object of `UpfConfig`              | `/api/v1/config`
`POST` | `/api/v1/config/logging_level`       | Set logging level (e.g., `debug`, `info`, `warn`, `error`).               | `/api/v1/config/logging_level`
`POST` | `/api/v1/config/logging_caller`      | Enable or disable displaying caller info in logs.                         | `/api/v1/config/logging_caller`
`POST` | `/api/v1/config/dataplane_ebpf`      | Bind dataplane interfaces and XDP attach mode.                            | `/api/v1/config/dataplane_ebpf`
`POST` | `/api/v1/config/dataplane_addresses` | Update N3/N9 interface IP addresses.                                      | `/api/v1/config/dataplane_addresses`
`POST` | `/api/v1/config/pfcp_n4`             | Update N4 PFCP connection (PFCP address, node ID, and remote nodes list). | `/api/v1/config/pfcp_n4`
`POST` | `/api/v1/config/pfcp_sxa`            | Update Sxa PFCP connection (address, node ID, and remote nodes list).     | `/api/v1/config/pfcp_sxa`
`POST` | `/api/v1/config/pfcp_sxb`            | Update Sxb PFCP connection (address, node ID, and remote nodes list).     | `/api/v1/config/pfcp_sxb`
`POST` | `/api/v1/config/pfcp_timers`         | Update PFCP heartbeat and association setup timers.                       | `/api/v1/config/pfcp_timers`
`POST` | `/api/v1/config/gtp_path`            | Update GTP peers and GTP echo request interval.                           | `/api/v1/config/gtp_path`

[POST] Example request body:

`/api/v1/config/logging_level`

```json
{
  "logging_level": "info"
}
```

`/api/v1/config/logging_caller`

```json
{
  "logging_caller": true
}
```

`/api/v1/config/dataplane_ebpf`

```json
{
  "interface_name": [
    "eth0",
    "eth1"
  ],
  "xdp_attach_mode": "generic"
}
```

`/api/v1/config/dataplane_addresses`

```json
{
  "n3_address": "10.100.200.14",
  "n9_address": "10.100.200.14"
}
```

`/api/v1/config/pfcp_n4`

```json
{
  "pfcp_address": "10.100.200.14:8805",
  "pfcp_node_id": "n4node1",
  "pfcp_remote_node": [
    "10.100.200.15",
    "10.100.200.16"
  ]
}
```

`/api/v1/config/pfcp_sxa`

```json
{
  "sxa_address": "10.100.200.14:8805",
  "sxa_node_id": "sxanode1",
  "sxa_remote_node": [
    "10.100.200.17",
    "10.100.200.18"
  ]
}
```

`/api/v1/config/pfcp_sxb`

```json
{
  "sxb_address": "10.100.200.14:8805",
  "sxb_node_id": "sxbnode1",
  "sxb_remote_node": [
    "10.100.200.19",
    "10.100.200.20"
  ]
}
```

`/api/v1/config/pfcp_timers`

```json
{
  "association_setup_timeout": 10,
  "heartbeat_timeout": 5
}
```

`/api/v1/config/gtp_path`

```json
{
  "gtp_peer": [
    "10.100.200.30:2152",
    "10.100.200.31:2152"
  ],
  "gtp_echo_interval": 60
}
```

### - Uplink PDR

Method | URL                           | Description                                                         | Example
------ | ----------------------------- | ------------------------------------------------------------------- | --------------------------
`GET`  | `/api/v1/uplink_pdr_map/{id}` | Get Uplink PDR values by TEID. Returns an object of `PdrUplinkElement`    | `/api/v1/uplink_pdr_map/1`
`PUT`  | `/api/v1/uplink_pdr_map/{id}` | Set Uplink PDR values by TEID. Returns a new object of `PdrUplinkElement` | `/api/v1/uplink_pdr_map/1`

[PUT] Example request body:

```json
{
  "teid": 2,
  "outer_header_removal": 0,
  "far_id": 1,
  "qer_id": 1,
  "trace": true
}
```

### - Downlink PDR

Method | URL                             | Description                                                                  | Example
------ | ------------------------------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------
`GET`  | `/api/v1/downlink_pdr_map/{id}` | Get Downlink PDR values by IPv4 or IPv6\. Returns an object of `PdrDownlinkElement`    | `/api/v1/downlink_pdr_map/2a03:d000:29a0:0509:0001:0000:1f86:9ec4`
`PUT`  | `/api/v1/downlink_pdr_map/{id}` | Set Downlink PDR values by IPv4 or IPv6\. Returns a new object of `PdrDownlinkElement` | `/api/v1/downlink_pdr_map/10.45.0.2`

[PUT] Example request body:

```json
{
  "ip": "2a03:d000:29a0:509:1:0:1f86:9ec4",
  "outer_header_removal": 0,
  "far_id": 1,
  "qer_id": 1,
  "trace": true
}
```

### - FAR map

Method | URL                    | Description                                                                   | Example
------ | ---------------------- | ----------------------------------------------------------------------------- | -------------------
`GET`  | `/api/v1/far_map/{id}` | Get FAR map element by id. Returns an object of `FarMapElement`               | `/api/v1/far_map/1`
`PUT`  | `/api/v1/far_map/{id}` | Set values for FAR map element by id. Returns a new object of `FarMapElement` | `/api/v1/far_map/1`

[PUT] Example request body:

```json
{
  "action": 0,
  "outer_header_creation": 0,
  "teid": 0,
  "remote_ip": 0,
  "transport_level_marking": 0
}
```

### - PFCP associations

Method | URL                              | Description                                                                 | Example
------ | -------------------------------- | --------------------------------------------------------------------------- | --------------------------------
`GET`  | `/api/v1/pfcp_associations`      | Lists the PFCP associations. Returns a list of `NodeAssociationDescription` | `/api/v1/pfcp_associations`
`GET`  | `/api/v1/pfcp_associations/full` | Lists the full PFCP associations. Returns objects of `NodeAssociation`      | `/api/v1/pfcp_associations/full`
`POST` | `/api/v1/pfcp_associations/release` | Starts UP-initiated release of every association. Returns 204 when the supervisor accepts the request and 503 when unavailable or shutting down. | `/api/v1/pfcp_associations/release`

Forwarding can continue after HTTP 204 during the graceful release period.
When the CP sends Association Release, the UPF stops forwarding before its
PFCP Release Response (TS 29.244 V20.2.0 §§6.2.8.2–3). Sessions can remain
visible while [cleanup](pfcp-transport.md) proceeds in batches of 64.

### - PFCP sessions

Method   | URL                     | Description                                                                                                                                                | Example
-------- | ----------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- | -----------------------------------------------
`GET`    | `/api/v1/pfcp_sessions` | Lists one page of sessions matching all supplied filters. | `/api/v1/pfcp_sessions?ip=192.168.1.1&teid=123`
`DELETE` | `/api/v1/pfcp_sessions` | Deletes a PFCP session by IMSI, MSISDN or session ID. Exactly one parameter required. Returns a `SessionReleaseResult`. | `/api/v1/pfcp_sessions?imsi=123456789012345`

#### PFCP session identifiers

Sessions in `GET /api/v1/pfcp_sessions` and `GET /api/v1/pfcp_associations/full`
include `localSEIDString` and `remoteSEIDString` with the exact unsigned decimal
values. Clients that support unsigned 64-bit JSON integers can keep using
`localSEID` and `remoteSEID`. These numeric keys now match the lower camel case
in Swagger. Case-sensitive clients reading `LocalSEID` or `RemoteSEID` must
update those names.

JavaScript clients should read the strings directly. Adjacent local IDs such as
`"7730941132800000002"` and `"7730941132800000003"` round to the same JavaScript
`Number`. A remote ID can reach `"18446744073709551615"`. Pass the local string
unchanged to `DELETE /api/v1/pfcp_sessions?id=7730941132800000002`. A successful
release returns `seidString`, the numeric `seid` and the boolean `epfar`.

### - Subscriber tracing

Method   | URL                        | Description                                                                                                                     | Example
-------- | -------------------------- | ------------------------------------------------------------------------------------------------------------------------------- | -----------------------------------------------
`GET`    | `/api/v1/subscriber_trace` | Lists active traces, optionally filtered by one IMSI or MSISDN.                                  | `/api/v1/subscriber_trace`
`POST`   | `/api/v1/subscriber_trace` | Start tracing by exactly one IMSI or MSISDN. Repeating the request succeeds. | `/api/v1/subscriber_trace?imsi=255018600005299`
`DELETE` | `/api/v1/subscriber_trace` | Stop tracing by one IMSI or MSISDN. Only an empty query stops all traces.                         | `/api/v1/subscriber_trace?msisdn=88095983595`

## Swagger API Documentation

To explore and test the API, you can use the Swagger API documentation. To access the Swagger UI, navigate to the following endpoint in your browser:

- GET /swagger/index.html

## API docs generation

[Reference documentation](https://github.com/swaggo/gin-swagger)

```bash
cd {repo_root}
go generate ./cmd/...
```

This runs `go tool swag init --propertyStrategy pascalcase --parseDependency --parseInternal --parseDepth 1 -g api/rest/handler.go` (see the `go:generate` directive in `cmd/main.go`).

## Authentication and response formats

The API listens on loopback by default. A non-loopback bind requires `UPF_API_TOKEN` (or `api_token` in the configuration). With a token configured, send `Authorization: Bearer <token>` on all management and Swagger requests. Only `GET /api/v1/health` is unauthenticated; it returns the JSON string `"OK"`. Set `api_allowed_origins` to explicit browser origins if needed; no cross-origin access is allowed by default. The separate metrics listener defaults to `127.0.0.1:9090` and has no authentication. Use TLS at a trusted reverse proxy or a private management tunnel across hosts.

```bash
curl -H "Authorization: Bearer $UPF_API_TOKEN" http://127.0.0.1:8080/api/v1/config
```

An empty session page returns `[]`. Session deletion takes exactly one query key (`imsi`, `msisdn` or `id`) and returns `seid`, `seidString` and `epfar` on success. A session ID must be a positive decimal uint64.
All trace methods reject simultaneous `imsi` and `msisdn` with HTTP 400. Trace
creation returns empty HTTP 201. Each PFCP endpoint accepts up to 1,024 active
records across IMSI and MSISDN. Repeating an active identifier preserves its
timestamp. If any endpoint is full, a new trace returns HTTP 503 and the
request leaves no partial trace. Delete a trace to free a slot.

The service omits the entire query string from access logs, including IMSI,
MSISDN, SUPI, GPSI and unrecognized parameters. Configure reverse proxies to
omit queries too. Capture files can contain subscriber data. The `dumps/`
directory has mode `0700` and new files have mode `0600`, including on rotation.
A full capture queue drops the incoming capture and increments `upf_pcap_drops_total`.

A lookup with no matches returns empty HTTP
404. Concurrent association releases coalesce into one follow-up pass after
the current release. HTTP 204 acknowledges acceptance by the supervisor. Configuration edits return HTTP 500 when the runtime edit is applied but the selected configuration file cannot be written.

To change XDP attach mode, first submit `interface_name: []` with the current mode to detach all links, then submit the desired interfaces and mode. Changing the mode while links are active returns HTTP 409.


### Request safety and HTTPS

The management and metrics listeners each accept up to 64 simultaneous
connections. Both set Go's `net/http` `MaxHeaderBytes` to 16 KiB and return
HTTP 431 if the normalized request line and fields (including Host) exceed
16 KiB. The parser allows extra read buffering and can discard whitespace,
so the original bytes on the wire may exceed that size.
After access checks, request bodies over 64 KiB receive HTTP 413. Submit a single JSON object
for each configuration edit. Supply every field once with its exact spelling
and case. Unknown, duplicate, missing and null fields return HTTP 400.
Access and panic logs omit query strings on both listeners.

GET and HEAD never change state ([RFC 9110 section 9.2.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.1)).
Every POST, PUT, PATCH and DELETE requires `Content-Type: application/json`, including
operations with an empty body, such as association release. Other media types return
415. A tokenless loopback listener accepts only loopback Host names/addresses or its
configured address, preventing a remote DNS name from rebinding to this API.

Configure `api_tls_cert_file` and `api_tls_key_file` together to serve HTTPS directly.
The files contain a PEM certificate chain and private key. Startup fails if either
is missing or invalid. TLS 1.2 and later are supported; TLS 1.0 and 1.1 are disabled
([RFC 8996 sections 4 and 5](https://www.rfc-editor.org/rfc/rfc8996.html#section-4), updating RFC 6750).
TLS does not replace the required bearer token outside loopback. If using plain HTTP
off loopback, provide equivalent transport security, such as a TLS proxy on an
isolated local network; startup logs a warning. Bearer tokens require confidentiality
in transit ([RFC 6750 section 5.3](https://www.rfc-editor.org/rfc/rfc6750.html#section-5.3)).
End-to-end TLS is recommended by [RFC 9700 section 2.6](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.6).
If terminating TLS at a proxy, protect its backend connection and sanitize security
headers as described in [section 4.13](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.13).
The shared administration token is not an OAuth authorization server or grant flow.

```yaml
api_address: 0.0.0.0:8080
api_tls_cert_file: /etc/eupf/tls/tls.crt
api_tls_key_file: /etc/eupf/tls/tls.key
```

Supply the token through `UPF_API_TOKEN`. The CLI accepts an `https://` URL in
`eupf_addr` or `--baseurl` and verifies the server certificate and hostname.
For a private CA, set `api_ca_bundle` in `config-cli.yaml`, `CLI_API_CA_BUNDLE`, or
`--api_ca_bundle` to a PEM CA file. There is no option to disable verification.
The Helm chart mounts `api.tls.existingSecret` at `/etc/eupf/tls`, selects HTTPS in
the optional CLI sidecar, and uses `api.tls.caBundleKey` when configured. Only the
UPF mounts the private key; the CLI mounts a separate projection containing only
the selected CA at `/etc/eupf/ca/ca.pem`. The server
certificate must cover the addresses clients use, including 127.0.0.1 for that sidecar.

Configuration edits validate a candidate copy with the startup validator. Invalid
values return 400 naming the setting before runtime or persistence changes. PFCP
endpoint edits resolve every peer and bind the candidate socket before committing;
a failure leaves the old socket, identity, connectors and file in place. N3/N9
interface edits preserve separately advertised N3/N9, S1-U/S5S8 and PA addresses.
