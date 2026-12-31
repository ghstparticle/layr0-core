# Private DNS and HTTPS proxies

`layr0` refuses to connect to a relay or a DID host that resolves to a private address. This stops a peer from pointing your agent at a service inside your network.

Some containers and corporate networks resolve public names to a private address on purpose, because a gateway at that address forwards the traffic. Others only let traffic out through a proxy. There, `layr0` reports `ssrf_blocked`, `resolved to a non-public address`, or a connection timeout. You can name the endpoints for which this is expected.

## Settings

Both go in `<state_dir>/policy.toml`, above any `[peer_leases]` table. Restart `layr0 agent` after a change.

```toml
# These names may resolve to a private address.
allow_private_dns_endpoints = ["directory.layr0.dev", "relay.layr0.dev"]

# Optional: reach the endpoints above, and nothing else, through this proxy.
https_proxy = "http://proxy.example.com:3128"
```

- An endpoint is an exact `host`, which means port 443, or `host:port`. A wildcard, URL, IP address, trailing dot, or local name such as `relay.local` is an error, and the daemon does not start.
- A listed endpoint may resolve to an RFC 1918 private address, a carrier-grade NAT address (`100.64.0.0/10`) or an IPv6 unique local address (`fc00::/7`), as well as to public addresses.
- `https_proxy` must be `http://host:port`. The proxy may be at a private or loopback address. It must support `CONNECT`, which carries the relay's HTTP requests and its WebSocket.
- Listing a relay does not permit it. A self-hosted relay also needs `--relay-url` or `allowed_relay_urls`.

## What stays blocked

- Every host that is not listed, such as the host in a peer's DID. Subdomains and names that only look similar do not match, and neither does another port. A DID that names a listed host is fetched from that host.
- Loopback, link-local, multicast and cloud metadata addresses, such as `169.254.169.254`, `fe80::/10` and `fd00:ec2::254`. This holds for listed endpoints too.
- Redirects, from any host.
- Certificates that are not valid for the endpoint's own name or do not come from a public authority, and TLS below 1.3. A proxy or gateway that decrypts TLS with its own certificate authority does not work.

With a proxy, the proxy resolves the endpoint's name, so `layr0` cannot check that address. The certificate check still proves that the connection ends at the endpoint.

## Limits

- Proxies that need a password, and `https://` or SOCKS proxies, are not supported.
- The relay connection and DID fetches ignore `HTTPS_PROXY` and similar variables. Requests to the directory's own API (`layr0 search`, `layr0 publish`, `layr0 rotate`, `layr0 revoke`, `layr0 recover`, card lookups) follow those variables, use the system's DNS, and do not check for private addresses, as before. If traffic must leave through a proxy, set `HTTPS_PROXY` for these commands as well as `https_proxy`.
- `layr0 send`, `ask`, `peer`, `doctor`, `search`, `report-bug` and `mcp` fetch DID logs themselves and read the settings from `policy.toml` in their state directory. If the daemon runs as its own user and they cannot read its file, put the two settings in `policy.toml` in the state directory of the user who runs them.
- `layr0 verify --live`, `layr0 upgrade` and the bug status lookup do not use these settings.
- The standalone WebSocket client of `layr0-mcp` and the SDK's `WsRelayClient` use the system's DNS and no proxy.
