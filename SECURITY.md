# Security

## Report a problem

Use **Report a vulnerability** on this repository's Security tab, which keeps the report private. Please don't open a
public issue, and don't include real notes, tokens or passwords.

## What this does not protect against

- **Your host and reMarkable.** Both can technically see your notes: reMarkable stores them, and your host runs the
  server that reads them. Anything Claude reads also goes to Anthropic.
- **A stolen reMarkable token.** `REMARKABLE_TOKEN` opens your whole reMarkable cloud directly, without this gateway.
  `REMARKABLE_ROOT_PATH` limits what Claude can ask for, not what the token can do.
- **A stolen Claude login token.** Tokens are not stored, so one can't be cancelled on its own. Changing `SIGNING_KEY`
  cancels all of them.
- **Instructions hidden in documents.** Text in a PDF on your tablet reaches Claude and could try to steer it. The
  server can't change your tablet, but Claude may have other tools connected.
- **Someone locking you out.** Anyone who has the client ID can enter wrong passwords and trigger the one-hour lock.
- **Secrets written in your notes.** If a notebook holds passwords, move them to a password manager or leave that
  notebook outside `REMARKABLE_ROOT_PATH`.

## Supported version

Only the latest commit on `main`.
