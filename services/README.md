# IAM services catalog

A catalog of services and associated privileges for each service.

## Scope score

Each service has an associated scope rating, indicating the potential
scope of an attack on the service:

- **CRITICAL**: The service potentially contains sensitive data from a
  significant fraction of organizational functions, interruption of
  the service would interrupt the main function of the organization,
  or exploit of the system could lead to significant privilege escalation.
  Examples include data warehouses, application workloads, and IAM controls.
- **HIGH**: The service potentially contains sensitive data from a single
  organizational function, or interruption of the service would prevent an
  organizational department from functioning. Examples include
  machine-learning backends and HRMS systems.
- **MEDIUM**: The service contains confidential data, or interruption
  of the service would incur operational cost. Examples include internal
  resource inventories.
- **LOW**: The service contains data that are not meant to be public,
  but are otherwise not sensitive. Examples include billing histories
  and API quota usage.
- **PUBLIC**: The service contains data that are meant to
  be public. Examples include DNS read privileges.

In addition to the service scope rating, individual service privileges may
have higher or lower ratings. For instance, read privileges on public data
will likely have a PUBLIC rating, but write permissions on the same data
can have a CRITICAL rating (e.g., for DNS configuration).

## Schema

Privileges are grouped within the catalog file system by service. Additional
directory nesting indicates subservices; within these directories each
privilege component is referenced with a single file in YAML format.

Each component has the following data:

- **name**: A human-readable name for the component
- **description**: A description of the component indicating its typical uses
- **scope**: One of the above scope ratings, indicating the generally applicable
  broadest scope of the component when used fully within a production
  environment
- **notes**: Any additional notes; these should indicate any reasoning behind
  assignment of the scope score
- **privileges**: Privileges available on the component; this is an object where
  each key is the privilege's identifier within the component, and each value
  obeys the following schema:
  - **risks**: An array of risks described within this catalog
  - **scope**: If present, overrides the component-wide scope; used, for example,
    when read privileges have differing scope from write privileges (such as DNS
    records, public web assets, SSL certificates, and the like)
  - **notes**: If present, any additional notes specific to this privilege; these
    should explain any scope override
  - **links**: If present, an array of additional links
  - **mitigations**: If present, describes the action(s) that an organization can take to avoid the risks associated with the privilege
- **links**: An array of external-reference URLs

Note that privilege identifiers are determined on a per-service basis from the
component's location on the file system and the privilege's key. For example,
GCP privileges are identified by combining component path elements (excluding
the file extension) with the privilege's key, then joining these with a `.`.
So privilege `create` within `services/gcp/storage/objects.yml` has key
`storage.objects.create`.

Salesforce privileges follow Salesforce's own permission names, so they match
what the Salesforce API returns:

- Object permissions live in `services/salesforce/objects/<SobjectType>.yml`,
  keyed by the `ObjectPermissions` field name without the `Permissions`
  prefix. So `ModifyAllRecords` in `objects/Account.yml` has key
  `Account.ModifyAllRecords`.
- System permissions live in `services/salesforce/permissions/<area>.yml`,
  keyed by the `PermissionSet` field name without the `Permissions` prefix.
  Their key is the field name alone, so `ModifyAllData` in
  `permissions/data.yml` has key `ModifyAllData`. The file only groups
  related permissions; moving a permission between files does not change its
  key.

## Adding a service

Each folder under `services/` is a service. To add one:

1. Add its id function to `SERVICE_IDS` in
   [scripts/generate.ts](../scripts/generate.ts). `generate.ts` fails if a
   service folder has no entry, or if a service has no privileges.
2. Create its BigQuery table, `iam_risk_2.privileges-<service>`, before
   merging. The tables are managed by Terraform in the P0 app repository
   (`iac/modules/catalog`). The deploy workflow takes its service list from
   the folders here and stops before loading anything if a table is missing.
3. Add the service to the app's and the catalog site's service lists after
   its data has loaded, so the app never queries a table that does not exist.
