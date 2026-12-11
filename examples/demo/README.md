# The two-minute demo

One command tells the whole product story on your machine, in seven steps. Each step prints one
plain line and the evidence under it. Every refusal comes from the running gateway, and the script
checks each signed record against the gateway's published key before it says so.

```bash
npm run quickstart        # once: local secrets, database, a key
npm run dev               # the gateway, in one terminal
npm run demo              # in a second terminal (node examples/demo/run-demo.mjs)
```

| Step | What you see                                                                                                                                                               |
| :--- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1    | A parent key with a destination allowlist (`example.com`, `example.org`), a spend cap and a named owner, and a registered secret (the value is never printed).             |
| 2    | Two child keys labelled as skills A and B, each limited to one of the parent's hosts. A child asking for a host the parent lacks is refused (`CHILD_WIDER_THAN_PARENT`).   |
| 3    | Skill A reaches its own host, and is refused skill B's host (`DESTINATION_NOT_ALLOWED`) with a signed record and receipt.                                                  |
| 4    | Skill A puts the registered secret in a request body: refused (`REGISTERED_SECRET_BLOCKED`), signed. The same request without the secret is not refused.                   |
| 5    | The children share the parent's budget. When it is spent, the next request is refused (`KEY_BUDGET_EXCEEDED`) and the record names the parent.                             |
| 6    | The parent is paused. One signed cancellation lists both children. The next request from each is refused (`KEY_PAUSED`), and its record points at the cancellation.        |
| 7    | The records are written to one run file per skill and verified offline with `examples/run-bundle/verify-run-bundle.mjs`. One byte is then changed in a copy, and it fails. |

## What it does behind the scenes

- **Admin endpoint.** Pausing a key, linking a child to a parent and registering a secret are admin
  tools, served by the admin Worker, not by `npm run dev`. If nothing answers at `SPHYR_ADMIN_URL`
  (default `http://127.0.0.1:8790`), the demo starts one for the run, over the same local database,
  and stops it at the end. It authenticates with `ADMIN_KEY_ID` from `.dev.vars` and never prints it.
- **Keys.** The console route that makes keys needs a GitHub login, which a local gateway does not
  have, so `local-setup.mts` writes the keys and the parent's allowlist and cap straight into the
  local database, the way `npm run quickstart` does. Nothing else is written that way.
- **Files it leaves behind** (all git-ignored): `.demo-run-skill-a.json`, `.demo-run-skill-b.json`
  (the run files), `.demo-run-skill-a.edited.json` (the copy with one byte changed), `.demo-keys/`
  (the local gateway's public key, in the layout `verify-run-bundle.mjs --keys` reads).
- **Run files.** The format holds one session per file, so each skill gets its own. Skill A's file
  holds steps 3 to 6 (it carries the cancellation). Skill B's holds what skill B did.

## Without internet

This machine may have none; the demo says so and does not pretend.

- Step 3: a request the gateway lets through ends in `DNS_FAILED`, because the gateway cannot look
  the host up. The demo points out that the record's rule is `DNS_FAILED`, a network rule, not a
  policy rule: the request passed every check that runs before the lookup (URL rules, secret checks,
  the destination allowlist, pause). Nothing was sent to the host. With internet you see a forwarded
  request and a record with `ALLOWED` and the upstream status.
- Step 5: the gateway refunds a request that fails to reach its host, so a cap cannot be spent down
  by requests that never complete. Without internet the demo uses a parent cap of zero and fills the
  gateway's local DNS cache for the two demo hosts (it removes the entries again at the end), so a
  request gets as far as the budget check. That is a stand-in, and the demo says so. With internet it
  sets a cap of six requests and spends it for real.

## If it does not run

- `No gateway answering`: start `npm run dev` first.
- `Run npm run quickstart first`: `.dev.vars` or `.quickstart.env` is missing.
- Admin endpoint did not come up: see `.demo-admin.log`. Another process may hold port 8790 or 9231.
- A database written by an older checkout may lack newer columns (`D1_ERROR`): move `.wrangler/state`
  aside and run `npm run quickstart` again.
- The demo creates new keys on every run and leaves them paused or capped; they are local only.
