# Deployment examples
The examples describe integration with different 5G core implementations.

Current free5GC SMFs allocate new local F-TEIDs in the CP without CHOOSE and
are incompatible with this release: eUPF rejects those requests with Cause 71
(TS 29.244 V20.1.0 clause 5.5.1). See
[free5GC #509](https://github.com/free5gc/free5gc/issues/509). The free5GC links
below are topology references pending an SMF change.

eUPF outbound connections is pure routed at the node. There is no embedded NAT, so external NAT should be used if address translation is needed.

See [advertised-address configuration](../advertised-addresses.md) for namespace
or external-address deployments, and [deferred deployment requests](../roadmap.md)
for the scope of the CNI, simulator and managed-cluster routing work.

## PFCP peer admission

Before upgrading, set `pfcp_peer_allow_list` to the source IPs or CIDRs of the SMF and any Sxa or Sxb peers as seen by eUPF. The same list applies to all three listeners. Wildcard binds such as `:8805` require a list even if the host has only one interface.

Replace the example addresses in Helm values before installing. The base chart binds to loopback, so set both `env.UPF_PFCP_ADDRESS` and `env.UPF_PFCP_PEER_ALLOW_LIST` for remote peers. Compose reads `UPF_PFCP_PEER_ALLOW_LIST` from the environment, for example `export UPF_PFCP_PEER_ALLOW_LIST=192.0.2.10,192.0.2.11`.

For an isolated lab with trusted sources, `pfcp_allow_any_peer: true`, `UPF_PFCP_ALLOW_ANY_PEER=true` or `--pfcp-allow-any-peer` permits an empty list. A configured list still restricts traffic.

## Docker-compose deployments

| 5G Core | RAN | Options | Deployment description |
| ------- | --- | ------- | ---------------------- |
| Open5GS | UERANSIM | - | [Open5GS](./open5gs-compose/README.md) |
| Open5GS | OpenAirInterface | - | Comming soon... |
| Free5GC | UERANSIM | - | [Free5GC](https://github.com/edgecomllc/free5gc-compose/blob/master/README.md) |
| Free5GC | UERANSIM | ULCL | [Free5GC with UpLink Classifier config throught three eUPFs](https://github.com/edgecomllc/free5gc-compose/tree/ulcl-n9upf-experimetns#ulcl-configuration) |
| OpenAirInterface 5G Core | OpenAirInterface 5G RAN	 | - | [OAI 5G SA mode with L2 nFAPI simulator](./oai-nfapi-sim-compose/README.md) |

## K8s deployments

In K8s BGP is used to announce the subscriber's subnet to the route table of Kubernetes cluster.

| 5G Core | RAN | Options | Deployment description |
| ------- | --- | ------- | ---------------------- |
| Open5GS | UERANSIM | Calico BGP | [Open5GS & Calico BGP](./open5gs-with-bgp/README.md) |
| Open5GS | UERANSIM | Calico BGP with Slices | [Open5GS & Calico BGP with Slices](./open5gs-with-bgp-and-slices/README.md) |
| Open5GS | UERANSIM | Load Balanced eUPF | [Open5GS & Load Balanced eUPF](./open5gs-with-scaling-eupf/README.md) |
| Open5GS | srsRAN | Calico BGP | [Open5GS & srsRAN & Calico BGP](./srsran-gnb/README.md) |
| Free5GC | UERANSIM | Calico BGP | [Free5GC & Calico BGP](./free5gc-with-bgp/README.md) |
| Free5GC | UERANSIM | ULCL | [Free5GC & ULCL](./free5gc-ulcl/README.md) |
| OpenAirInterface 5G Core | OpenAirInterface 5G RAN | - | [OAI](./oai/README.md) |
