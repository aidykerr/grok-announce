# Grok Announce — announce on your home Alexa speakers from Grok in your Tesla

A single-tool MCP server for Home Assistant that lets **Grok announce an arbitrary spoken message on your home Alexa (Echo) speakers** — including from **Grok in a Tesla**.

Verified working end-to-end from Grok in a Tesla Model 3: ask Grok in the car to announce something, and it plays on the house Echos.

## Why this exists

Grok connects to Home Assistant through the [Jenik5 Grok Connector](https://github.com/Jenik5/GrokConnectorForHomeAssistant), but that connector can only run **fixed, pre-configured actions**. It cannot pass a variable message, temperature, or any other value. So Grok cannot announce an arbitrary message through it.

This add-on is a separate, minimal MCP server that exposes exactly **one tool**:

```
announce_message(message)
```

It sets a Home Assistant `input_text` helper, then sends the message to your Alexa speakers through the built-in **Alexa Devices** integration (`notify.send_message` to the Everywhere group). It runs alongside the Jenik5 connector — the two do not conflict.

## What you need

- Home Assistant (with the **Alexa Devices** integration set up, and an `input_text` helper, e.g. `input_text.alexa_announcement`)
- A publicly reachable Home Assistant (e.g. DuckDNS + NGINX reverse proxy)
- A Grok account (free tier works — see the note on allocations below)
- A Tesla with Grok, or the Grok app / grok.com

## Install

1. Copy this folder to your Home Assistant local add-ons directory (e.g. `/local_apps/grok_announce/`).
2. In Home Assistant, go to **Settings → Add-ons → Local** (or the App store) and install **Grok Announce**.
3. Fill in the add-on **Configuration**:
   - `ha_url`: your Home Assistant URL, e.g. `http://homeassistant.local.hass.io:8123`
   - `ha_token`: a Home Assistant long-lived access token for a dedicated non-admin user (create a user just for this, e.g. `grok_announce`)
   - `oauth_username`: a username Grok will sign in with (e.g. your first name)
   - `oauth_password_hash`: a **bcrypt** hash of the password you choose for that username (generate it with `python3 -c "import bcrypt; print(bcrypt.hashpw(b'YOUR-PASSWORD', bcrypt.gensalt()).decode())"`)
   - `grok_client_id`: `grok`
   - `grok_client_secret`: any random secret — Grok will use this as its OAuth client secret
   - `public_url`: your public base URL for this service, e.g. `https://YOUR-DOMAIN.duckdns.org/announce-mcp`
   - `max_message_length`: `200`
   - `rate_limit_seconds`: `10`
4. Start the add-on. It listens on port `8000`.

## Expose it through NGINX

Proxy `/announce-mcp/` to the add-on, and — importantly — proxy the OAuth protected-resource metadata path too, or Grok will land on Home Assistant's own OAuth page instead of this service's:

```nginx
location /announce-mcp/ {
    proxy_pass http://127.0.0.1:8000/;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
}

location /.well-known/oauth-protected-resource/announce-mcp/ {
    proxy_pass http://127.0.0.1:8000/.well-known/oauth-protected-resource/announce-mcp/;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

## Pair it in Grok

Do this on a **desktop browser** at grok.com — the Grok iPhone app cannot add OAuth credentials for a custom connector.

1. In Grok, go to **Connect Apps → Add MCP Server**.
2. Name: `Home Announcements`
3. Server URL: `https://YOUR-DOMAIN.duckdns.org/announce-mcp/mcp`
4. Leave Headers blank, tap **Add MCP**.
5. Grok shows **OAuth Credentials Required**:
   - Client ID: `grok`
   - Client Secret: the `grok_client_secret` from your add-on configuration
   - Authorization Endpoint: `https://YOUR-DOMAIN.duckdns.org/announce-mcp/authorize`
   - Token Endpoint: `https://YOUR-DOMAIN.duckdns.org/announce-mcp/token`
   - Scopes: `announce` (type it and confirm with Enter)
   - Token Auth Method: `client_secret_post`
   - Tap **Save & Connect**.
6. Sign in on the page that appears with your `oauth_username` and the password you chose. Tap **Sign in** once and wait.

## Test it

From Grok in your Tesla, say:

> Use the Home Announcements connector to announce "this is a test" on the house speakers

Warn the household first. The message should play on your Echo speakers.

## Things that tripped us up (and the fixes)

- **Grok said it "couldn't access the parameter" / only saw the Home Assistant tool.** The MCP Python SDK's StreamableHTTP transport rejects requests whose `Host` header isn't allow-listed (HTTP 421 Misdirected Request). Pairing works, but every `POST /mcp` is rejected, so Grok can never list or call the tool. The fix is in `server.py`: pass `TransportSecuritySettings(allowed_hosts=[...])` to `mcp.streamable_http_app()`, with your public domain in the list.
- **Grok landed on Home Assistant's login page instead of this service's.** The MCP SDK advertises protected-resource metadata under the domain root, and Home Assistant answers that path with its own OAuth metadata. The NGINX location for `/.well-known/oauth-protected-resource/announce-mcp/` above fixes it.
- **"Redirect URI not registered for client."** Build registered redirect URIs as `AnyUrl`, not `AnyHttpUrl` — Pydantic URL equality is type-strict and identical text still compares unequal across those types.
- **Sign-in posted to the wrong address.** The login form must post to the full public URL (`https://YOUR-DOMAIN.../announce-mcp/login`), not a relative `/login` — a relative path posts to the domain root, which NGINX routes to Home Assistant (404).
- **"Sign-in request expired" on a quick sign-in.** A double-submit issued an auth code and deleted the login state, so the second submit failed. The sign-in button now disables itself on submit. Login-state TTL is 30 minutes.
- **Pairing on the iPhone fails.** The Grok iOS app cannot add OAuth credentials for a custom connector, and on iPhone Safari the redirect back to grok.com gets intercepted by the Grok app, so the web page never receives the code. Pair on a desktop browser.
- **Grok free-tier limits.** The phone app and grok.com share one free allocation; Grok in the Tesla appeared to work while the phone/web allocation was exhausted. That behaviour is observed, not confirmed xAI policy — don't rely on it. Pair on grok.com on a desktop, test from the car.
- **The announcement didn't sound even though Grok said it was done.** The tool sets the helper and then calls `notify.send_message` to the Everywhere group. If the Everywhere speaker group is missing or its entity is unavailable in Home Assistant, the message lands in the helper but nothing speaks. Check the group exists in the Alexa app (Devices → Speaker Groups → Everywhere). Note: once you delete the Everywhere group, Amazon often won't let you recreate a group with that exact name — you may need a different name, or target the individual Echo notify entities instead. After creating or recreating a speaker group, **reload the Alexa Devices integration** in Home Assistant — it only checks for new devices at startup and every 24 hours, so a new group won't appear on its own. Alexa's own voice announce ("Alexa, announce...") broadcasts to all Echos regardless of speaker groups, which is a useful cross-check.

## Security notes

- This service exposes **one tool only**, and it can only set one hardcoded `input_text` helper and announce to one hardcoded notify target. It cannot read or change anything else in Home Assistant.
- Use a **dedicated non-admin** Home Assistant user with a long-lived token for this service — never your admin account.
- Home Assistant has no per-entity restriction for the Users group, so containment relies on the one-tool design, the hardcoded entity IDs, and the token never leaving the Pi.
- Keep the `grok_client_secret` and the OAuth password private. Never paste them in chat or in a public issue.

## Acknowledgements

- Built on the [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) (MIT licensed). The OAuth provider is adapted from the SDK's official `examples/servers/simple-auth` example, with SQLite persistence, bcrypt passwords, refresh-token rotation, and a static client for Grok added.
- Works alongside the [Jenik5 Grok Connector](https://github.com/Jenik5/GrokConnectorForHomeAssistant) for Home Assistant — this add-on does not modify or replace it, it adds the one thing that connector can't do (passing a variable message).
- Not affiliated with xAI, Tesla, Amazon, or Home Assistant.

## Files

- `server.py` — the FastMCP server, OAuth provider, and announce tool
- `config.yaml` — Home Assistant add-on manifest and configuration schema
- `Dockerfile`, `run.sh`, `requirements.txt` — add-on packaging
