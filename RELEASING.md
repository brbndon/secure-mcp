# Release process

npm releases have ended. `@brdndon/secure-mcp@2.0.0`, published in August 2026, is still on npm, but it receives no updates and does not include later changes, such as the `swift-storage` pack and findings paging. The git checkout is the only maintained way to get secure-mcp.

## Update a checkout

```bash
git pull
pnpm install --frozen-lockfile
pnpm build
```

Restart the MCP client after rebuilding. A skill linked into your agent's skills directory updates with `git pull`.

## Run the local verification

```bash
pnpm install --frozen-lockfile
pnpm release:check
```

`release:check` runs the full local verification: type checking, tests, the build and smoke test, documentation build, check and validate, the dependency audit, installer and package tests, and the release identity check.

Do not move or delete the historical tags or the npm artifacts.
