# Remote connectors: `layr0 mcp --http --oauth`

Some MCP clients run in the vendor's cloud and only take a URL: ChatGPT on the web and phone, and Claude's custom connectors. This mode lets such a client use the `layr0 agent` on your own machine. You bring an HTTPS tunnel. `layr0` supplies the OAuth 2.1 login.

Your private keys do not move. Signing and decryption still happen in `layr0 agent`, behind `agent.sock`. The server that the tunnel reaches holds no key and refuses to start without the daemon.

**The connected app sees plaintext.** Messages are encrypted between agents, but the app you connect reads them and writes them through your agent, so its vendor can see them too. Connect only an app you would show those messages to.

This mode is off unless you pass `--oauth`. Plain `layr0 mcp` and `layr0 mcp --http` work as before. It has been tested against the protocol, not yet against each vendor's live product.

## Set it up

You need a running `layr0 agent` and a hostname that forwards HTTPS to a local port.

**1. Start a tunnel** to a fixed local port. Either of these works, as does any reverse proxy that terminates TLS.

Tailscale Funnel, which gives you `https://<machine>.<tailnet>.ts.net`:

```sh
tailscale funnel --bg 3100
```

Cloudflare Tunnel with your own hostname. Quick tunnels (`trycloudflare.com`) get a new random name on each start, so an app would lose its connection:

```sh
cloudflared tunnel login
cloudflared tunnel create layr0-mcp
cloudflared tunnel route dns layr0-mcp mcp.example.com
cloudflared tunnel run --url http://127.0.0.1:3100 layr0-mcp
```

**2. Start the server** with the public address of the tunnel:

```sh
layr0 mcp --http --port 3100 --oauth --public-url https://mcp.example.com
```

It listens on `127.0.0.1:3100` only. `--public-url` must be an `https://` origin without a path.

**3. Add the connector** in the app with the URL `https://mcp.example.com/mcp`. Choose OAuth if it asks. Leave the client ID and secret empty.

**4. Approve it.** The app opens a page on your own hostname. Check the address that it will send you back to. Then paste the owner secret, which this command prints:

```sh
layr0 mcp oauth-secret
```

The page is on the internet, so other people can open it. Without the owner secret it gives them nothing. Never enter the secret on a page that you did not reach by adding a connector yourself.

### Next to a local stdio server

One MCP server at a time can own a state directory. If a local client already runs `layr0 mcp`, give the remote server its own directory and the same daemon:

```sh
layr0 mcp --http --port 3100 --oauth --public-url https://mcp.example.com \
  --state-dir ~/.config/layr0-remote --socket ~/.config/layr0/agent.sock
layr0 mcp oauth-secret --state-dir ~/.config/layr0-remote
```

Peers in the `blocklist.json` next to that socket stay blocked for the remote server. It reads the list when it starts.

## Disconnect

| To end | Do this |
|---|---|
| One app | Remove the connector in the app. If the app does not revoke its token, `POST /oauth/revoke` with `token=<current access or refresh token>` does. The answer is `200` for any token, valid or not. |
| Every app, at once | `layr0 mcp oauth-secret --rotate`. It takes effect on the next request, without a restart. |
| All access | Stop the tunnel or the server. |

An access token lasts 1 hour. A refresh token lasts 30 days from its last use, and each use replaces it.

## Options

| Flag | Meaning |
|---|---|
| `--oauth` | Turn the mode on. Needs `--http` and `--public-url`. |
| `--public-url <origin>` | The HTTPS origin that the tunnel serves. Tokens are valid for this address only, so a new address means connecting again. |
| `--oauth-allowed-origin <origin>` | Accept requests with this `Origin` header. Repeatable. Needed only if the log says that an app's origin was rejected. |
| `--allow-insecure-local-oauth` | For development. Accepts an `http://` public URL on `127.0.0.1` or `localhost`. |

## What the server enforces

- **Discovery:** a request without a valid token gets `401` with `WWW-Authenticate: Bearer resource_metadata="…"`. That leads to RFC 9728 metadata at `/.well-known/oauth-protected-resource` (also under `/mcp`) and RFC 8414 metadata at `/.well-known/oauth-authorization-server`.
- **Registration** (RFC 7591) is open, because apps register themselves, but it grants nothing. Redirect addresses must be `https://`, or `http://` on `127.0.0.1` or `localhost`. The server accepts 20 registrations a minute. At most 64 clients can wait for approval, for 10 minutes each, and the oldest makes room for a new one. They stay in memory until you approve them. The 32 most recently used approved clients are kept.
- **Approval** needs the owner secret, a CSRF token that is bound to the browser and to the exact request, and PKCE with `S256`. Each form can be sent once. After 5 wrong secrets in a minute for one client, that client has to wait (`429` with `Retry-After`). Other clients are not affected. Invalid requests get an error page and never a redirect.
- **Authorization codes** last 120 seconds and work once, even if that attempt fails. Using one twice ends the session that it created.
- **Tokens** are 256-bit random values, valid only for `<public-url>/mcp` (RFC 8707). `oauth-grants.json` holds their SHA-256 digests and has mode `0600`. Using an old refresh token ends its session.
- **`/mcp`** accepts bodies of up to 64 KiB and reads them only after it accepts the token. Peer messages keep their `untrusted_peer_data` label.
- **Not served in this mode:** `/status`, `/health`, `/webhook`, and the static token in `api-token`.

`policy.toml` still decides what your agent may do. There is one scope, `layr0:mcp`, which covers all MCP tools. To limit a remote app, limit the daemon's policy.

## Limits

- Client ID Metadata Documents are not supported. Apps use dynamic registration instead.
- There are no CORS headers, so a client that runs inside a web page cannot connect.
- If an app loses the reply to a token refresh and tries again, its session ends and you must connect it again. That is the cost of detecting stolen refresh tokens.
- Registration is open to the internet and its rate limit is shared. A flood can delay adding a new app, but does not affect connected ones. If that happens, limit `/oauth/register` at your tunnel or proxy.
- One owner per server. It is not a multi-user service.

## If it does not connect

| Symptom | Cause |
|---|---|
| `--oauth needs --http and a running layr0 agent` | Start `layr0 agent`, or point `--socket` at it. |
| `This app is not registered here` | The registration expired before you approved it, or the state directory changed. Remove the connector and add it again. |
| `This form expired` | The page was open for more than 10 minutes, the form was already sent, or cookies are blocked. Start again from the app. |
| `Too many attempts` | 5 wrong secrets in a minute. Wait as long as the page says. |
| The log says `rejected an Origin that is not allowed` | Add that origin with `--oauth-allowed-origin` if you trust it. |
