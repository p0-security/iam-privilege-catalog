#!/usr/bin/env ts-node

import * as path from "node:path";
import * as fs from "node:fs/promises";
import * as yaml from "yaml";
import { size, omit, sum, sortBy, pick, kebabCase, snakeCase } from "lodash";
import { sys } from "typescript";

const ROOT = path.resolve(__dirname, "..");
const OUTPUT_PATH = "dist";
const RISKS_FOLDER = "risks";
const SERVICES_FOLDER = "services";

const SERVICE_IDS = {
  aws: (path: string, key: string) => `${path.split("/").at(-1)}:${key}`,
  azure: (path: string, key: string) => `${path}/${key}`,
  gcp: (path: string, key: string) => `${path.replace(/\//g, ".")}.${key}`,
  k8s: (path: string, verb: string) => {
    const [api, objectName] = path.split("/").slice(-2);
    return `${api}/${objectName}.${verb}`;
  },
  // Object permissions live in objects/<SobjectType>.yml and are identified as
  // <SobjectType>.<permission>; system permissions live in permissions/<area>.yml
  // and are identified by their PermissionSet field name alone (without the
  // "Permissions" prefix), since Salesforce names them uniquely.
  salesforce: (path: string, key: string) =>
    path.startsWith("objects/") ? `${path.split("/").at(-1)}.${key}` : key,
  workspace: (path: string, key: string) =>
    `${path.toUpperCase()}_${snakeCase(key).toUpperCase()}`,
};

let exitFlag = 0;

const recursiveRead = async (
  base: string,
  location: string,
  cb: (data: any, file: string) => Promise<void>
) => {
  for (const c of await fs.readdir(location)) {
    const file = path.join(location, c);
    const stat = await fs.stat(file);
    if (stat.isFile() && file.endsWith(".yml")) {
      const buffer = await fs.readFile(file, { encoding: "utf-8" });
      try {
        const data = yaml.parse(buffer);
        await cb(data, file);
      } catch (error: any) {
        if (error instanceof yaml.YAMLParseError) {
          console.warn(`${error.message}\n${file}`);
        }
      }
      continue;
    }
    if (stat.isDirectory()) {
      await recursiveRead(base, file, cb);
    }
  }
};

const generateRisks = async (base: string) => {
  const model: Record<string, any>[] = [];
  await recursiveRead(base, base, async (data, file) => {
    const id = path.relative(base, file).replace("/", ":").slice(0, -4);
    model.push({ id, ...data });
  });
  await fs.mkdir(OUTPUT_PATH, { recursive: true });
  await fs.writeFile(
    path.join(OUTPUT_PATH, "risks.json"),
    JSON.stringify(model, undefined, 2),
    { encoding: "utf-8" }
  );
  console.log(`Wrote ${size(model)} risks`);
  return model;
};

const generateRiskMd = async (model: Record<string, any>[]) => {
  const sorted = sortBy(model, (m) => m.id);
  const header = `# Risk reference

`;
  const texts = sorted.map(
    (m) => `
#### \`${m.id}\` - ${m.name}

*Score*: \`${m.score}\`

${m.description}

*Mitigations*:
${
  m.mitigations?.map((m: any) => `- ${m}`).join("\n") ??
  "(no mitigations for this risk)"
}

*Links*:
${m.links?.map((m: any) => `- ${m}`).join("\n") ?? "(no links for this risk)"}
`
  );
  const all = header + texts.join("\n\n");

  await fs.mkdir(OUTPUT_PATH, { recursive: true });
  await fs.writeFile(path.join(OUTPUT_PATH, "risks.md"), all, {
    encoding: "utf-8",
  });
};

const privilegeToMd = (privilege: Record<string, any>) =>
  `
### ${privilege.name}

${privilege.parent.description}

*Notes*:
${privilege.parent.notes ?? "(no notes for this component)"}

### \`${privilege.id}\`

*Scope*: \`${privilege.scope}\`

${privilege.description ? `${privilege.description}\n\n` : ""}*Risks*:
${
  (privilege.risks?.length ?? 0) > 0
    ? privilege.risks?.map((v: any) => `- \`${v}\``).join("\n")
    : "(no known risks for this privilege)"
}

*Notes*:
${privilege.notes ?? "(no notes for this privilege)"}

*Links*:
${
  (privilege.links?.length ?? 0) > 0
    ? privilege.links.map((v: any) => `- ${v}`).join("\n")
    : "(no links for this privilege)"
}
`.trim();

const generatePrivileges = async (base: string, risks: string[]) => {
  const model: Record<string, Record<string, any>[]> = {};
  await fs.mkdir(OUTPUT_PATH, { recursive: true });
  // Each folder under services/ is a service. Its id function must be defined
  // in SERVICE_IDS; a folder without one fails the build rather than being
  // skipped, so a new service can't be dropped from the output unnoticed.
  const serviceDirs = (await fs.readdir(base, { withFileTypes: true }))
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();
  for (const sid of serviceDirs) {
    if (!(sid in SERVICE_IDS)) {
      console.warn(
        `No SERVICE_IDS entry for service folder '${path.join(
          SERVICES_FOLDER,
          sid
        )}'; add one in scripts/generate.ts`
      );
      exitFlag |= 8;
      continue;
    }
    console.log(`Generating privilege catalog for service '${sid}'`);
    model[sid] = [];
    const serviceBase = path.join(base, sid);
    await recursiveRead(serviceBase, serviceBase, async (data, file) => {
      const privileges = data.privileges as Record<string, any>;
      for (const [key, value] of Object.entries(privileges)) {
        if (!value) {
          console.warn(`Null privilege at ${path.relative(ROOT, file)}:${key}`);
          exitFlag |= 2;
          continue;
        }
        for (const risk of value.risks) {
          if (!risks.includes(risk)) {
            console.warn(
              `Missing risk ${risk} at ${path.relative(ROOT, file)} ${key}`
            );
            exitFlag |= 4;
          }
        }
        const pData = {
          ...omit(data, "description", "notes", "privileges"),
          ...value,
          // Privileges may override the file-level component metadata with their
          // own `parent` (used by Azure, where some operations on a shared path
          // describe a distinct component); otherwise inherit the file's.
          parent: value.parent ?? pick(data, "description", "notes"),
          links: [...(data.links ?? []), ...(value.links ?? [])],
        };
        const id = SERVICE_IDS[sid as keyof typeof SERVICE_IDS](
          path.relative(serviceBase, file).slice(0, -4),
          key
        );
        model[sid].push({ id, ...pData });
      }
    });
    if (model[sid].length === 0) {
      console.warn(`No privileges found for service '${sid}'`);
      exitFlag |= 16;
    }
    // Write each privilege's markdown exactly once, after all files for the
    // service have been read (previously re-wrote the whole accumulated set per
    // input file — O(n^2), which is prohibitive for large services like azure).
    const serviceOutputPath = path.join(OUTPUT_PATH, sid);
    await fs.mkdir(serviceOutputPath, { recursive: true });
    for (const priv of model[sid]) {
      const filePath = path.join(serviceOutputPath, `${priv.id}.md`);
      const dirPath = path.dirname(filePath);
      await fs.mkdir(dirPath, { recursive: true });
      await fs.writeFile(filePath, privilegeToMd(priv), {
        encoding: "utf-8",
      });
    }
  }
  await fs.writeFile(
    path.join(OUTPUT_PATH, "privileges.json"),
    JSON.stringify(model, undefined, 2),
    { encoding: "utf-8" }
  );
  console.log(
    `Wrote ${sum(Object.values(model).map((m) => size(m)))} privileges`
  );
};

void (async () => {
  const risks = await generateRisks(path.join(ROOT, RISKS_FOLDER));
  await generatePrivileges(
    path.join(ROOT, SERVICES_FOLDER),
    risks.map((v) => v.id)
  );
  await generateRiskMd(risks);
  sys.exit(exitFlag);
})().catch(console.error);
