# Immune code inventory — GitHub Action

Tells the people who run the firewall what the application actually exposes. On every change it lists the
HTTP endpoints declared in the code (method, route, body kind, whether authentication is required) and the
firewall rules those endpoints justify.

- **Pull request**: scans the checkout and the merge base, and writes the difference to the job summary:
  endpoints added, removed and changed, plus the rules that would be proposed for the routes the PR touches.
  Nothing is sent anywhere.
- **Push to the default branch**: scans and publishes the manifest (with the diff against the previous
  commit when that commit is available) to the Immune control plane.
- **Anything else** (other branches, `workflow_dispatch`): scans and writes the summary.

The scan is static. Source files are parsed with the TypeScript compiler; nothing from the repository is
imported, installed or executed, so it is safe on pull requests from forks.

## Usage

See [`example-workflow.yml`](./example-workflow.yml).

| Input | Default | |
| --- | --- | --- |
| `control-plane-url` | | Base URL of the control plane. `https` only (`http` is accepted for `localhost`). |
| `application-id` | | Immune application the inventory belongs to. |
| `api-key` | | Immune API key; pass a secret. Empty → publishing is skipped with a warning. |
| `working-directory` | `.` | Directory to scan, relative to the workspace. Must stay inside it. |
| `soft-fail` | `false` | `true` turns a failed scan or publish into a warning. |

Requirements on the runner: `bash`, `git` and Node.js 20 or newer (GitHub-hosted runners have all three).

## What is published

`POST {control-plane-url}/v1/applications/{application-id}/code-inventory` with
`Authorization: Bearer <api-key>` and the body described by `CodeInventoryPublishSchema` in
`@immune/repo-inventory/contract`:

```json
{ "commit": "<sha>", "ref": "refs/heads/main", "repository": "owner/name", "generatedAt": "<ISO 8601>", "manifest": { }, "diff": { } }
```

The request has a 10 s timeout, is retried twice on network errors, 429 and 5xx, and never follows redirects.

## Security notes

- Workflow inputs and event fields reach the script only as environment variables. Nothing from
  `${{ inputs.* }}` or `${{ github.* }}` is interpolated into shell source.
- The API key is read from the environment by the CLI, is never a command-line argument and is never printed.
- The job needs `permissions: contents: read` and nothing else.
- Pull requests from forks get no secret: the diff is still reported and publishing is skipped.
- Routes, file names and keys shown in the summary come from the repository; markup in them is neutralised.
- With `fetch-depth: 0` and `persist-credentials: false` the action makes no network call on pull requests.
  With a shallow clone it tries `git fetch --depth=1 origin <base sha>`, and reports the scan without a diff
  if that fails.

## Limits

- Rules are proposals. `deny` is only suggested for endpoints resolved with high or medium confidence in
  files with nothing left unresolved; everything else is `log`. `require-credentials` always needs review.
- `auth` is `required` only when the code shows it (a middleware or helper from a known list). No evidence
  means `unknown`, never `none`.
- See `packages/repo-inventory` for what each framework extractor resolves.

## Building

The action runs `dist/cli.cjs`, a single-file bundle of the `@immune/repo-inventory` CLI:

```sh
pnpm --filter @immune/repo-inventory build:action
```

`dist` is ignored at the repository root and re-included by this directory's `.gitignore`: the bundle has to
be committed for `uses: OWNER/REPO/integrations/github-action@<sha>` to work, and rebuilt whenever
`packages/repo-inventory/src` changes.
