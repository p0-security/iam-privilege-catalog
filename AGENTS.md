# AGENTS.md

Guidance for agents and people adding or changing entries in this catalog.
These rules come from the repo's history: commit bodies that reclassified
privileges, and reviewer comments on merged PRs. Where the existing files
disagree with a rule below, follow the rule; older files are not precedent.

Read [risks/README.md](risks/README.md) and
[services/README.md](services/README.md) first. They define the risk scores,
scope scores, and the YAML schema.

## RISK vs SCOPE

These are two separate axes. Most review corrections in this repo come from
mixing them up.

- **RISK** is what an attacker can _do_ with a privilege: the effect on the
  data or system. It is set by choosing risk ids from `risks/` (for example
  `exfiltration:data`, `impact:spend`). Each risk carries its own score
  (CRITICAL, HIGH, MEDIUM, BOOST, EVASION, LOW). Risk does not depend on how
  big or sensitive the target system is.
- **SCOPE** is how sensitive the data or system behind the privilege is: the
  blast radius if it is abused. It is set with `scope:` on the component, and
  optionally overridden per privilege. Values are CRITICAL, HIGH, MEDIUM, LOW,
  PUBLIC. Scope does not depend on what the privilege lets you do.

In short: scope is about the sensitivity of the data or system; risk is about
the effect on it.

Rules that follow from this:

1. **Never put a risk score in `scope`.** `scope: BOOST` or `scope: EVASION`
   is invalid (fixed in 820fdfa).
2. **Don't lower a privilege's scope because its risk is low.** A `get` or
   `list` on a CRITICAL resource touches the same asset as `delete`; the
   difference is already captured by the risk ids. Leave scope alone and let
   the risks differ.
3. **Override scope only when the privilege really reaches different data or
   a different blast radius**, and explain why in that privilege's `notes`.
   Example: DNS record sets are `scope: MEDIUM`, but `create` and `update`
   are `scope: CRITICAL` because they allow domain takeover
   ([resourceRecordSets.yml](services/gcp/dns/resourceRecordSets.yml)).
4. **Base component scope on what the resource holds.** Resources that hold
   no data (for example instance templates) are not CRITICAL just because a
   related resource is.

## Assigning risks

1. **Put the risk on the privilege most directly required for the exploit.**
   When an exploit needs two privileges, tag the one that acts on the asset
   or bypasses the safeguard, since it can be exploited alone when the other
   condition already exists. Give the enabling privilege only the risks it
   carries on its own, and name the other privilege in `notes`.
   - Creating a network policy and assigning it: assignment gets the risk,
     because it can be abused alone if a vulnerable policy already exists.
     Creation alone is not exploitable.
   - BigQuery `jobs.create` is `[impact:spend]`; the table permissions carry
     the data risks ([jobs.yml](services/gcp/bigquery/jobs.yml), PR #196).
   - Kubernetes `bind` and `escalate` carry `escalation:privilege`; role and
     binding `create`/`update` do not, because the API blocks escalation
     without `bind`/`escalate` (af7d8a4).
2. **Don't claim a risk the caller must already hold.** If an exploit
   requires `iam.serviceAccounts.actAs` or impersonation of the target
   identity, the privilege is not itself a takeover or escalation. Say so in
   `notes` (379bb80, 9b5e2e2). Running an existing workload that already has
   an identity attached is `escalation:lateral` (ea90a13).
3. **Verify the exploit path before adding a risk.** Check the API reference
   and response shape, and reproduce it where you can. Claims have been
   removed when the API turned out to omit the sensitive field (d3375b9,
   f1c95d0, a0a079d). If you could not verify a privilege, say so in `notes`
   rather than guessing.

   An exploit does not need a CVE. Most real attacks abuse privileges that
   work as designed: a finding that holding a privilege lets an attacker
   escalate, steal data, or persist is exactly what this catalog records.
   Published attack research, incident reports, and vendor advisories that
   show such a path are good evidence; cite them in `links`.

4. **`escalation:privilege` vs `escalation:lateral`.** Privilege means more
   permissions inside the same system. Lateral means a new identity, service,
   or project, usually through service-account impersonation (891bd23).
   `actAs`, `getAccessToken`, `signJwt`, and `signBlob` are lateral.
5. **Use the standard sets for IAM policy privileges.**
   - `getIamPolicy`: `[discovery:account, discovery:policy]`
   - `setIamPolicy`: `[escalation:privilege, impact:access, destruction:policy]`
6. **Discovery is not access.** `discovery:*` means learning what exists.
   Reading contents is `exfiltration:data`.
7. **Secret and credential reads are `exfiltration:crypto`** (plus
   `exfiltration:data` for general secret stores). The crypto risk already
   implies account takeover.
8. **Don't add a risk another tagged risk already implies.**
   `destruction:data` and `destruction:network` already imply `impact:dos`.
   Deleting infrastructure that holds data is `destruction:data`; deleting
   ephemeral volumes is not.
9. **Use the narrowest risk that fits.** Deleting logs is `destruction:logs`;
   disabling monitoring or alerting is `destruction:defense` (EVASION);
   billing reads are `discovery:finance`; resource creation that costs money
   is `impact:spend`.
10. **List every known privilege on a component.** A privilege with no risk
    gets `risks: []`. Never omit the `risks` key: `scripts/generate.ts`
    silently drops the rest of the file when it is missing.

## Writing `notes` and `description`

- **Use plain, concise English in every `notes` and `description` field.**
  Short sentences, common words, no filler. Say what the resource or
  privilege does and why it is classified the way it is.
- Write for a public reference: factual and reserved. Leave out how you
  arrived at the classification and how this catalog works internally.
- Component `notes` explain the component's scope (reviewers ask "why
  CRITICAL?" when they don't).
- Privilege `notes` explain the exploit path, which other privileges it
  needs, and any scope override.
- Add links to the provider's API or IAM docs. Reputable exploit writeups are
  fine as supporting links.

## YAML style

- GCP and Kubernetes key order: `name`, `description`, `scope`, `notes`,
  `privileges`, `links`.
- Sort privilege keys alphabetically.
- Use folded `>-` for prose, not literal `|` blocks.
- Short risk lists use flow style (`[a, b]`); long ones use block style.
- `mitigations` is plural and a list.
- The file path is the identifier, so name files after the provider's
  resource exactly. See `SERVICE_IDS` in
  [scripts/generate.ts](scripts/generate.ts) for how each provider's ids are
  built.
- Don't hand-edit AWS files to restyle them; they are generated by
  [scripts/copy-aws-permissions-cloud.ts](scripts/copy-aws-permissions-cloud.ts).

## Before committing

Run what CI runs:

```bash
yarn install
yarn prettier --check .
yarn cspell ./risks ./services
yarn ts-node scripts/generate.ts
```

Add new permission names and jargon to the `words` list in
[cspell.json](cspell.json).

`generate.ts` only fails on unknown risk ids and null privileges. It does not
check scope values or required keys, and YAML parse errors only print a
warning. Read its output for warnings and check that your entries appear in
`dist/`.

## Commits and PRs

- Subject: conventional-commit style with the provider, and the ticket id if
  there is one: `feat(gcp): add Cloud Monitoring privileges (GW-70)`. Use
  `fix(...)` for reclassifications.
- When a commit changes existing classifications, state the principle behind
  the change in the body so reviewers can check it against other entries.
- Keep PRs to roughly 15-50 privileges. Large batches have been closed in
  favor of smaller ones.
- PR description: a short summary and a test plan listing the commands above.
