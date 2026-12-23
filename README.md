# rmkbl

Read your reMarkable notebooks from Claude, on the web or your phone, through a server you host yourself.

[remarkable-mcp](https://github.com/SamMorrowDrums/remarkable-mcp) connects a reMarkable to Claude on your own
computer. Using it from claude.ai or the mobile app means running it on the public internet, so it needs a login.
This project adds one: a small OAuth gateway (`gateway.py`) that lets in one app, Claude, and one person, you.

The gateway is about 500 lines of Python with no database. You can also [reuse it](#use-it-with-another-mcp-server)
to put a single-user login in front of a different MCP server.

> Unofficial, and not affiliated with reMarkable or Anthropic. It uses reMarkable's unofficial cloud API, which can
> change without notice.

## What you can ask

- "What did I write in my notebook yesterday?"
- "Find every page that mentions the kitchen project."
- "Turn the to-do list on page 3 of my journal into a table."

Claude can browse and search your library, read documents, view pages as images (including handwriting) and export a
document. It can't upload, rename, move or delete anything.

## How it works

```mermaid
flowchart LR
    C[Claude] -->|OAuth login, then signed token| G[gateway.py]
    subgraph Your server
        G --> M[remarkable-mcp, read-only]
    end
    M --> R[reMarkable cloud]
```

1. Claude sends you to the gateway's login page, where you enter your password.
2. The gateway gives Claude a signed token that lasts an hour and renews in the background.
3. Each request with a valid token goes to remarkable-mcp, which fetches the page from your reMarkable cloud.

## What you need

- A reMarkable tablet with a Connect subscription
- A Claude plan that supports custom connectors
- Python 3.11 or newer and Git, for one setup step on your computer
- Somewhere to run a Docker container behind HTTPS. The steps below use [Render](https://render.com).

## Setup

**1. Get a reMarkable token.** Fork this repository, clone your fork on your own computer, then run this inside it:

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python register.py
```

On Windows, use `.venv\Scripts\` in place of `.venv/bin/`.

The script asks for a one-time code from <https://my.remarkable.com/device/desktop/connect> and prints your token.
Treat it like a password: it can open your whole reMarkable cloud.

**2. Deploy.** In Render, choose New → Blueprint and pick your fork. Render generates the four secrets and asks you
for `REMARKABLE_TOKEN` and `REMARKABLE_ROOT_PATH` (see [Configuration](#configuration)).

**3. Check it.** `https://<your-service>.onrender.com/healthz` should show `ok`. `/mcp` on the same address should
show a `401` error, because you haven't logged in.

**4. Connect Claude.** In claude.ai, add a custom connector:

- URL: `https://<your-service>.onrender.com/mcp`
- Client ID and Client Secret, under advanced settings: `OAUTH_CLIENT_ID` and `OAUTH_CLIENT_SECRET` from Render's
  Environment page

**5. Log in.** Claude opens the login page. Enter `OWNER_PASSWORD` from Render's Environment page and choose Allow.

### Other hosts

Copy `.env.example` to `.env`, fill it in, and run the container behind a reverse proxy that handles HTTPS:

```sh
docker build -t rmkbl .
docker run --env-file .env -p 127.0.0.1:10000:10000 rmkbl
```

## Configuration

| Variable | What it is |
|---|---|
| `REMARKABLE_TOKEN` | The line `register.py` printed |
| `REMARKABLE_ROOT_PATH` | The folder Claude may read, such as `/Work`, or `/` for everything |
| `OAUTH_CLIENT_ID` | Any random string, 16 characters or more |
| `OAUTH_CLIENT_SECRET` | Any random string, 32 characters or more |
| `OWNER_PASSWORD` | The password you type on the login page, 16 characters or more |
| `SIGNING_KEY` | Signs login tokens, 32 characters or more. Changing it logs everyone out |
| `PUBLIC_URL` | The server's `https://` address. Render fills this in for you |
| `PORT` | Port to listen on. Defaults to `10000` |

## Security

- Every `/mcp` request needs a signed token from this server's own login.
- There is one pre-registered client, and dynamic registration is off. Login codes go only to Claude's callback
  addresses, work once, expire in 5 minutes and require PKCE.
- Five wrong passwords within 15 minutes lock the login page for an hour.
- Access tokens last 1 hour. You log in again after 30 idle days, or after 90 days regardless.
- The gateway checks every tool against a read-only list and won't start if it finds one it doesn't know.

[SECURITY.md](SECURITY.md) covers the limits of this design and how to report a problem.

## Use it with another MCP server

`build_app()` wraps any server built with the MCP Python SDK. To protect a different one:

1. In `main()`, import your server in place of `remarkable_mcp.server` and replace the `REMARKABLE_*` settings.
2. List the tools you want to allow in `READ_ONLY_TOOLS`.
3. Change `SCOPE` and the wording on the login page.
4. Swap the dependency in `requirements.txt`.

The gateway is built for one person. For several users, use a full identity provider instead.

## Troubleshooting

- **The first request is slow.** Render's free plan sleeps when idle and takes about a minute to wake. A paid plan
  stays on.
- **"Too many wrong passwords."** Wait an hour or restart the service.
- **"Refusing to start, unreviewed tools."** The installed remarkable-mcp has a tool the gateway doesn't know. Read
  what it does before adding it to `READ_ONLY_TOOLS` in `gateway.py`.
- **A secret may have leaked.** Change `SIGNING_KEY` and `OWNER_PASSWORD`, then reconnect Claude.
- **The reMarkable token may have leaked.** Remove the device at <https://my.remarkable.com>, then run `register.py`
  again.

## Contributing

Bug reports and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) has the development setup.

## Credits

The reMarkable side is [remarkable-mcp](https://github.com/SamMorrowDrums/remarkable-mcp) by Sam Morrow and
contributors, installed as a dependency.

## License

[MIT](LICENSE)
