# caddy-anubis

A Caddy module that integrates [Anubis](https://github.com/TecharoHQ/anubis) proof-of-work challenges to protect upstream resources from scraper bots and AI crawlers.

Source: [marpisco/caddy-anubis](https://github.com/marpisco/caddy-anubis)

## Installation

The Anubis Go module does not include its generated browser assets. Build Caddy from a checkout with a matching Anubis checkout whose assets have been generated.

This requires Go 1.26.3 or newer, Node.js 24 or newer, npm, a Rust toolchain with the `wasm32-unknown-unknown` target (Anubis 1.28 builds its WebAssembly proof-of-work modules with it), gzip, zstd, brotli, and xcaddy.

```bash
git clone https://github.com/marpisco/caddy-anubis.git
cd caddy-anubis

go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest

ANUBIS_DIR="$(mktemp -d)"
ANUBIS_VERSION="$(go list -m -f '{{.Version}}' github.com/TecharoHQ/anubis)"
git clone --branch "$ANUBIS_VERSION" --depth 1 https://github.com/TecharoHQ/anubis.git "$ANUBIS_DIR"

(
    cd "$ANUBIS_DIR"
    npm ci
    npm run assets
)

xcaddy build \
    --with github.com/marpisco/caddy-anubis=. \
    --replace github.com/TecharoHQ/anubis="$ANUBIS_DIR"
```

## Usage

There are two directives:

- `init_anubis` is the Anubis server of a site. Place it once in the site block, outside any `handle`. It serves the challenge assets and API under `/.within.website/` and takes the site's options.
- `anubis` is where the challenge is enforced. Place it in front of what should be protected, at the top level or inside `route`/`handle` blocks.

```caddy
example.com {
    init_anubis {
        policy_file /etc/caddy/anubis/policy.yaml
    }

    # Called by programs: no challenge
    handle /api/* {
        reverse_proxy localhost:8080
    }

    # Everything else is protected
    handle {
        anubis
        reverse_proxy localhost:8080
    }
}
```

Every site has its own Anubis server, with its own policy, signing key and challenge store. Sites in the same Caddy do not affect each other, and a site without these directives is left alone.

A site that protects everything can use `anubis` alone, with the options on it:

```caddy
example.com {
    anubis {
        policy_file /etc/caddy/anubis/policy.yaml
    }
    reverse_proxy localhost:8080
}
```

Without `init_anubis`, the `anubis` handler must also receive the requests to `/.within.website/`, so do not scope it to a path.

### Options

`init_anubis` and a standalone `anubis` take the same options:

```caddy
init_anubis {
    # Path to an Anubis policy file. Default: the policy built into Anubis.
    policy_file /etc/caddy/anubis/policy.yaml

    # Domain attribute of the Anubis cookie. Default: none (host-only cookie).
    cookie_domain example.com

    # File with the signing key: a hex-encoded 32-byte ed25519 seed, for
    # example from `openssl rand -hex 32`, readable only by Caddy.
    # Default: a new key on every config load.
    ed25519_private_key_hex_file /etc/caddy/anubis/example.com.key

    # Where Anubis fetches the real pages to read their Open Graph tags.
    # Required when the policy enables openGraph without overrides.
    opengraph_target http://localhost:8080

    # Let Anubis answer /robots.txt with its built-in file.
    # Default: off, the site's own robots.txt is served.
    serve_robots_txt
}
```

`anubis` has one option of its own, which works in both layouts:

```caddy
anubis {
    # Redirect allowed visitors to a fixed URL instead of calling the next handler
    target https://example.com
}
```

In a site with `init_anubis`, `target` is the only option an `anubis` handler may set; put the others on `init_anubis`. This mistake is not caught by `caddy validate`: the configuration loads, and the requests that reach that handler answer 500.

An unknown option, a missing or extra argument, a missing or invalid policy file or key file fails `caddy validate` and `caddy reload`; the running configuration keeps serving.

### Cookies and keys across sites

Each site should have its own key file and its own cookie:

- Do not set `cookie_domain` to a parent domain shared by sites that each have their own `init_anubis`. The cookie name is the same, so with different keys each site invalidates the other's cookie.
- Sites that share a key file accept each other's cookies when their rules are the same: Anubis checks the signature and the rule, not the site.

### Policy file

Everything else is configured in the [Anubis policy file](https://anubis.techaro.lol/docs/admin/policies): the rules, the challenge difficulty (`thresholds` and the `challenge` of a rule), the store backend (`store`) and Open Graph passthrough (`openGraph`).

A client that matches no rule is allowed by Anubis' default thresholds. A policy that only challenges browser-like user agents lets a client such as `curl` through; add a catch-all rule if that is not wanted.

### Client address

The module passes Caddy's resolved client IP to Anubis and overwrites any `X-Real-IP` header sent by the client. When Caddy is behind a proxy, configure Caddy's trusted proxies so it resolves the original client address:

```caddy
{
    servers {
        trusted_proxies static 173.245.48.0/20 103.21.244.0/22
        trusted_proxies_strict
        client_ip_headers CF-Connecting-IP
    }
}
```

Without trusted proxies, client-address headers are ignored and the address of the direct peer is used.

### Access log

A challenge page and a deny page are both answered with status 200 by default, so the access log cannot tell them from the real page. The module records what Anubis decided in two request variables, which `log_append` can add to the access log:

```caddy
example.com {
    log {
        output file /var/log/caddy/example.com.access.log
        format json
    }
    log_append anubis_result {http.vars.anubis_result}
    log_append anubis_rule {http.vars.anubis_rule}

    init_anubis
    handle {
        anubis
        reverse_proxy localhost:8080
    }
}
```

`anubis_result` is one of:

- `allow`: a rule allowed the request without a challenge.
- `challenge`: a challenge page was served.
- `pass`: the request carried a valid challenge cookie and went through.
- `deny`: a rule denied the request.

`anubis_rule` is the name of the rule that decided. Both are `null` for requests Anubis did not check: the paths under `/.within.website/`, and requests that never reach an `anubis` handler. A solved challenge shows as a request to `/.within.website/x/cmd/anubis/api/pass-challenge` answered with 302.

Anubis also adds the headers `X-Anubis-Rule`, `X-Anubis-Action` and `X-Anubis-Status` to the requests it lets through to the upstream. The module removes any copies sent by the client. Since Anubis 1.28 these headers exist only for allowed and passed requests, so the module takes the rule of a challenge or a deny from the log records Anubis writes while it checks the request. This does not change what Anubis prints.

Anubis' own Prometheus counters are not exposed by Caddy's metrics endpoint. Anubis writes one log line per challenge issued and per denied request, through its own logger, to Caddy's standard error.

### Reloads

- Without `ed25519_private_key_hex_file`, the signing key is created when the configuration is loaded, so after a `caddy reload` or a restart every visitor solves the challenge again. With it, cookies stay valid.
- The default in-memory store is also created per load. A challenge that is open during a reload fails once, and the visitor gets a new one.
- Do not use `store: bbolt` in the policy file. Anubis never closes the database, so the next `caddy reload` waits for its file lock forever.
- Anubis' in-memory store leaves one goroutine behind per Anubis server on every config load, until Caddy restarts. The module builds a server only where one is used: one per `init_anubis`, and one per `anubis` handler that works without it.

### Custom images and CSS

The challenge page shows Anubis' mascot and uses Anubis' own stylesheet. Both are MIT licensed like the rest of Anubis, so
replacing them is allowed. Upstream's paid BotStopper offers the same through its `OVERLAY_FOLDER` setting; with this module,
Caddy can do it with a `rewrite`.

The page loads these files:

| Path under `/.within.website/` | What it is |
|---|---|
| `x/cmd/anubis/static/img/pensive.webp` | Shown while the browser works on the challenge |
| `x/cmd/anubis/static/img/happy.webp` | Shown when the challenge is solved, just before the redirect |
| `x/cmd/anubis/static/img/reject.webp` | Shown on the error and deny pages |
| `x/xess/xess.css` (`xess.min.css` in release builds) | The page's stylesheet |

The page links each with a cache-buster query (`?cacheBuster=<version>`, `?cachebuster=<version>` for the CSS). Your files
can have any format; the browser goes by the `Content-Type` that Caddy sends, not by the file name.

`xess.css` sets these variables on `:root`, with a light variant under `@media (prefers-color-scheme: light)`:
`--body-sans-font`, `--body-preformatted-font`, `--body-title-font`, `--background`, `--text`, `--text-selection`,
`--preformatted-background`, `--link-foreground`, `--link-background`, `--blockquote-border-left`, `--progress-bar-outline`
and `--progress-bar-fill`. It also loads its fonts (Geist, Podkova, Iosevka Curly) with `@font-face` from `./static/`.
A replacement keeps the same selectors (`main`, `body`, `.centered-div`, `#status`, `#progress`, `.bar-inner`, `pre`, `a`,
`h1`–`h5`, `blockquote`, `footer`). The page also has an inline `<style>` after the stylesheet link that sets the progress
bar to `#b16286` on `#progress` (`outline`) and `.bar-inner` (`background-color`), so a replacement needs `!important` on
those two. Fonts must come from the same site or the page's CSP may block them: serve them next to the stylesheet.

A `handle` block for these paths does not work: `init_anubis` answers every request under `/.within.website/` itself,
before any `handle` runs. `rewrite` runs earlier in Caddy's directive order, so rewrite the paths to one outside
`/.within.website/` and serve that:

```caddy
(anubis_custom) {
	@anubis_img path_regexp anubis_img ^/\.within\.website/x/cmd/anubis/static/img/(happy|pensive|reject)\.webp$
	rewrite @anubis_img /.anubis-custom/img/{re.anubis_img.1}.svg
	@anubis_css path /.within.website/x/xess/xess.css /.within.website/x/xess/xess.min.css
	rewrite @anubis_css /.anubis-custom/anubis.css
	handle_path /.anubis-custom/* {
		root * /etc/caddy/anubis-custom
		header Cache-Control "public, max-age=3600"
		file_server
	}
}

example.com {
	init_anubis
	import anubis_custom
	handle {
		anubis
		reverse_proxy localhost:8080
	}
}
```

With this, `/etc/caddy/anubis-custom/` holds `anubis.css`, the fonts it references with relative URLs (for example
`./fonts/…`), and `img/happy.svg`, `img/pensive.svg`, `img/reject.svg`. Check the result with a fresh query string, which
skips any cache: `curl -sI "https://example.com/.within.website/x/cmd/anubis/static/img/happy.webp?v=$RANDOM"` must show your
file's `Content-Type`.

Caching: Anubis serves its files with `Cache-Control: max-age=14400`, and the cache-buster only changes with the Anubis
version. Browsers (and a CDN in front of the site) that fetched the original files keep them for up to 4 hours after you
switch, unless the CDN's cache is purged.

### Limitations

- With Open Graph passthrough, Anubis requests the page from `opengraph_target` with the visitor's `Host` header while it builds the challenge page.

## Development

Tests start a real Caddy on ports 2999 and 9080 and need the Anubis checkout with generated assets, as in the installation steps:

```bash
cp go.mod /tmp/go.mod && cp go.sum /tmp/go.sum
go mod edit -modfile=/tmp/go.mod -replace=github.com/TecharoHQ/anubis="$ANUBIS_DIR"
go test -modfile=/tmp/go.mod ./...
go vet -modfile=/tmp/go.mod ./...
```

## Credits

- [Anubis](https://github.com/TecharoHQ/anubis) - the proof-of-work challenge engine.
