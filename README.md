\# Vault least-privilege policy: demo-a-reader



A deployment job needs to read `secret/demo-a` and nothing else. This replaces an overly broad inherited policy with `demo-a-reader`.



\## Environment

\- Vault v2.2.2, dev server (`vault server -dev`), http://127.0.0.1:8200

\- Windows PowerShell 5.1

\- `secret/` verified as a KV v2 mount with `vault secrets list -detailed` (`map\[version:2]`)

\- Dummy values only. No real secrets or tokens are included.



\## The policy (demo-a-reader.hcl)



&#x20;   path "secret/data/demo-a" {

&#x20;     capabilities = \["read"]

&#x20;   }



\## Why the inherited policy was too broad

The inherited policy gave `read` and `update` on `secret/data/\*`.

\- Existing secrets: `read` lets the job read every secret under `secret/`, including `demo-b`. `update` lets it overwrite any of them by writing a new version.

\- Absent secrets: the policy has no `create`, so it cannot make new secrets. In KV v2 a first write to a new path needs `create`, and a write to an existing path needs `update`.

\- The job only needs to read `demo-a`, so it needs neither the wildcard nor `update`.



\## CLI path vs API path

`vault kv get -mount=secret demo-a` is shorthand for the API path `secret/data/demo-a`. KV v2 policies must be written against `secret/data/...`. A policy on `secret/demo-a` would match nothing.



\## How to rerun

1\. Start a fresh dev server: `.\\vault.exe server -dev` and copy the printed root token. A fresh server is required because phase 1 needs `demo-a` and `demo-b` to be absent.

2\. In a second PowerShell window in the same folder, run: `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`

3\. Then run: `.\\permission-check.ps1 -RootToken "<root token>" | Out-File -Encoding ascii evidence.txt`



The root token is used only for setup: installing policies, creating the restricted token and seeding dummy secrets. Every check uses the restricted token, created with `vault token create -policy=demo-a-reader -no-default-policy`. The token is never printed.



\## What the script checks

\- The token has only `demo-a-reader`: no `default`, `root` or identity policies.

\- Before the secrets exist: creating `demo-a` and `demo-b` is denied.

\- After root seeds them: reading `demo-a` succeeds. Reading `demo-b` and writing either path are denied.

\- ACL administration is denied: list, read `assessment-existing`, create `assessment-new`, update and delete `assessment-existing`.

\- The same read and write checks through the CLI.



A required denial only passes on HTTP 403 (or CLI "permission denied"). A 400, a 404 or a connection failure counts as FAIL.



Result: see `evidence.txt`, which ends with `RESULT: ALL CHECKS PASSED`.



\## Limitations

\- The dev server is in-memory and loses everything when stopped. It prints its root token to the console, uses plain HTTP, and has no TLS, audit devices or AppRole.

\- I did not run the inherited policy itself. The explanation above follows Vault's capability rules.

\- Older versions of `demo-a` are not restricted separately.

\- The script was tested only on Windows PowerShell 5.1.

