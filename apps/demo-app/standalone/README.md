# Ledgerly

Invoicing demo application. Every record is synthetic; the sign-in identities and their password are test fixtures.

`npm ci && npm start` serves it on `127.0.0.1:4210`. It is meant to sit behind a reverse proxy or tunnel: the access
log reads the client address from the proxy's headers.

`lodash` is pinned to 4.17.11 on purpose: `PUT /settings` merges a JSON body with `lodash.defaultsDeep`, which that
version exposes to prototype pollution (CVE-2019-10744). Do not deploy this anywhere that matters.
