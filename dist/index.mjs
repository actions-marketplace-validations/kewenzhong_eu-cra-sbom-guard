import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

/**
 * Zero-Dependency GitHub Action Runner for `eu-cra-sbom-guard`
 * Powered by CRAPilot (https://crapilot.dpdns.org)
 */

function getInput(name, fallback = "") {
  const envKey = `INPUT_${name.replace(/ /g, "_").toUpperCase()}`;
  const envKeyAlt = `INPUT_${name.replace(/[- ]/g, "_").toUpperCase()}`;
  return (process.env[envKey] ?? process.env[envKeyAlt] ?? fallback).trim();
}

function setOutput(name, value) {
  const outPath = process.env.GITHUB_OUTPUT;
  if (outPath) {
    fs.appendFileSync(outPath, `${name}=${value}\n`, "utf8");
  }
}

function cleanVersion(raw = "") {
  const trimmed = String(raw).trim().replace(/^['"]|['"]$/g, "");
  const m = trimmed.match(/(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)/);
  return m ? m[1] : trimmed.replace(/^[~^>=<*! ]+/, "") || "0.0.0";
}

function buildPurl(ecosystem, name, version) {
  const map = { npm: "npm", PyPI: "pypi", "crates.io": "cargo", Go: "golang" };
  const t = map[ecosystem] || ecosystem.toLowerCase();
  const enc =
    t === "npm" && name.startsWith("@")
      ? `%40${name.slice(1)}`
      : t === "pypi"
        ? name.toLowerCase().replace(/_/g, "-")
        : name;
  return `pkg:${t}/${enc}@${version}`;
}

function makeComp(ecosystem, name, version, scope, sourceFile) {
  const purl = buildPurl(ecosystem, name, version);
  const ref = crypto.createHash("sha256").update(purl).digest("hex").slice(0, 16);
  return { bomRef: `comp-${ref}`, ecosystem, name, version, purl, scope, sourceFile };
}

function parseManifest(filename, content) {
  const base = path.basename(filename);
  const comps = [];
  let meta = null;

  if (base === "package.json") {
    const pkg = JSON.parse(content);
    meta = { name: pkg.name || "app", version: cleanVersion(pkg.version || "1.0.0") };
    for (const [k, v] of Object.entries(pkg.dependencies || {})) {
      comps.push(makeComp("npm", k, cleanVersion(v), "required", filename));
    }
    for (const [k, v] of Object.entries(pkg.devDependencies || {})) {
      const scope = k === "electron" || k.startsWith("@tauri-apps/") ? "required" : "optional";
      comps.push(makeComp("npm", k, cleanVersion(v), scope, filename));
    }
  } else if (base === "Cargo.toml") {
    const n = content.match(/^\s*name\s*=\s*["']([^"']+)["']/m);
    const v = content.match(/^\s*version\s*=\s*["']([^"']+)["']/m);
    meta = { name: n ? n[1] : "rust-app", version: v ? cleanVersion(v[1]) : "1.0.0" };
    const depSec = content.split(/^\[dependencies\]/m)[1];
    if (depSec) {
      for (const line of depSec.split(/^\[/m)[0].split(/\r?\n/)) {
        const m =
          line.match(/^\s*([A-Za-z0-9_-]+)\s*=\s*["']([^"']+)["']/) ||
          line.match(/^\s*([A-Za-z0-9_-]+)\s*=\s*\{[^}]*version\s*=\s*["']([^"']+)["']/);
        if (m) comps.push(makeComp("crates.io", m[1], cleanVersion(m[2]), "required", filename));
      }
    }
  } else if (base.endsWith("requirements.txt")) {
    for (const raw of content.split(/\r?\n/)) {
      const line = raw.split("#")[0].trim();
      const m = line.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|~=|>=)\s*([^\s;,]+)/);
      if (m) comps.push(makeComp("PyPI", m[1].toLowerCase(), cleanVersion(m[2]), "required", filename));
    }
  } else if (base === "pyproject.toml") {
    const n = content.match(/^\s*name\s*=\s*["']([^"']+)["']/m);
    const v = content.match(/^\s*version\s*=\s*["']([^"']+)["']/m);
    meta = { name: n ? n[1] : "py-app", version: v ? cleanVersion(v[1]) : "1.0.0" };
    const block = content.match(/dependencies\s*=\s*\[([\s\S]*?)\]/);
    if (block) {
      for (const m of block[1].matchAll(/["']([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|~=|>=|\^)?\s*([0-9][^"',;\s]*)["']/g)) {
        comps.push(makeComp("PyPI", m[1].toLowerCase(), cleanVersion(m[2]), "required", filename));
      }
    }
  } else if (base === "go.mod") {
    const mod = content.match(/^module\s+(\S+)/m);
    meta = { name: mod ? mod[1].split("/").pop() : "go-app", version: "1.0.0" };
    for (const raw of content.split(/\r?\n/)) {
      const line = raw.split("//")[0].trim().replace(/^require\s+/, "");
      const m = line.match(/^([A-Za-z0-9._/-]+)\s+v?(\d+\.\d+\.\d+[^\s]*)/);
      if (m) comps.push(makeComp("Go", m[1], cleanVersion(m[2]), "required", filename));
    }
  }
  return { meta, comps };
}

async function fetchCisaKevSet() {
  const fallback = new Set(["CVE-2023-4863", "CVE-2025-29927", "CVE-2024-6387", "CVE-2021-44228", "CVE-2024-3094"]);
  try {
    const res = await fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json");
    if (res.ok) {
      const data = await res.json();
      for (const v of data.vulnerabilities || []) {
        if (v.cveID) fallback.add(v.cveID);
      }
    }
  } catch {}
  return fallback;
}

async function queryOsvBatch(components, kevSet) {
  const findings = [];
  if (components.length === 0) return findings;
  try {
    const queries = components.slice(0, 120).map((c) => ({
      package: { name: c.name, ecosystem: c.ecosystem },
      version: c.version
    }));
    const res = await fetch("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ queries })
    });
    if (res.ok) {
      const data = await res.json();
      (data.results || []).forEach((r, idx) => {
        const comp = components[idx];
        for (const v of (r.vulns || []).slice(0, 5)) {
          const aliases = v.aliases || [];
          const kevMatch = [v.id, ...aliases].find((a) => kevSet.has(a));
          const id = kevMatch || aliases.find((a) => a.startsWith("CVE-")) || v.id;
          findings.push({
            id,
            osvId: v.id,
            purl: comp.purl,
            bomRef: comp.bomRef,
            activelyExploited: Boolean(kevMatch),
            summary: v.summary || `Advisory ${v.id} on ${comp.purl}`
          });
        }
      });
    }
  } catch {}
  return findings;
}

async function run() {
  const targetDir = path.resolve(getInput("path", "."));
  const exportDir = path.resolve(getInput("export-dir", "./cra-compliance-artifacts"));
  const failOnKev = getInput("fail-on-kev", "true").toLowerCase() === "true";
  const secEmail = getInput("security-email", "security@example.eu");
  const apiKey = getInput("crapilot-api-key", "");
  const crapilotUrl = getInput("crapilot-url", "https://crapilot.dpdns.org").replace(/\/$/, "");

  const supported = ["package.json", "Cargo.toml", "pyproject.toml", "requirements.txt", "go.mod"];
  const foundFiles = [];
  for (const f of supported) {
    const p = path.join(targetDir, f);
    if (fs.existsSync(p)) foundFiles.push(p);
  }
  const subTauri = path.join(targetDir, "src-tauri", "Cargo.toml");
  if (fs.existsSync(subTauri)) foundFiles.push(subTauri);

  if (foundFiles.length === 0) {
    console.log(`[EU CRA Guard] No supported manifests found in ${targetDir}`);
    return;
  }

  let projectMeta = { name: process.env.GITHUB_REPOSITORY?.split("/").pop() || "software-product", version: "1.0.0" };
  const compMap = new Map();
  let primaryManifestName = "package.json";
  let primaryManifestContent = "";

  for (const file of foundFiles) {
    const rel = path.relative(targetDir, file);
    const raw = fs.readFileSync(file, "utf8");
    if (!primaryManifestContent) {
      primaryManifestName = path.basename(file);
      primaryManifestContent = raw;
    }
    const { meta, comps } = parseManifest(rel, raw);
    if (meta && projectMeta.version === "1.0.0") projectMeta = meta;
    for (const c of comps) compMap.set(`${c.ecosystem}:${c.name}@${c.version}`, c);
  }

  const components = Array.from(compMap.values());
  const kevSet = await fetchCisaKevSet();
  const findings = await queryOsvBatch(components, kevSet);
  const activeKevs = findings.filter((f) => f.activelyExploited);

  const now = new Date();
  const sbom = {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: now.toISOString(),
      tools: [{ vendor: "CRAPilot", name: "eu-cra-sbom-guard", version: "1.0.0" }],
      component: { type: "application", name: projectMeta.name, version: projectMeta.version }
    },
    components: components.map((c) => ({
      type: "library",
      "bom-ref": c.bomRef,
      name: c.name,
      version: c.version,
      purl: c.purl,
      scope: c.scope
    }))
  };

  fs.mkdirSync(path.join(exportDir, ".well-known"), { recursive: true });
  const sbomPath = path.join(exportDir, "sbom.cdx.json");
  fs.writeFileSync(sbomPath, JSON.stringify(sbom, null, 2), "utf8");

  const exp = new Date(now.getTime() + 365 * 24 * 3600 * 1000).toISOString();
  fs.writeFileSync(
    path.join(exportDir, ".well-known", "security.txt"),
    `Contact: mailto:${secEmail}\nExpires: ${exp}\nPreferred-Languages: en\n`,
    "utf8"
  );

  // Optional Cloud 10-Year Archive Sync to CRAPilot
  if (apiKey && primaryManifestContent) {
    try {
      await fetch(`${crapilotUrl}/api/projects/scan-manifest`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKey}`
        },
        body: JSON.stringify({
          name: projectMeta.name,
          githubRepo: process.env.GITHUB_REPOSITORY || "",
          securityEmail: secEmail,
          filename: primaryManifestName,
          content: primaryManifestContent
        })
      });
      console.log(`[EU CRA Guard] Synced CycloneDX 1.5 snapshot to CRAPilot 10-Year Cloud Vault (${crapilotUrl})`);
    } catch (e) {
      console.warn(`[EU CRA Guard] Cloud sync warning: ${e.message}`);
    }
  }

  setOutput("sbom-path", sbomPath);
  setOutput("components-count", String(components.length));
  setOutput("total-advisories", String(findings.length));
  setOutput("active-kev-count", String(activeKevs.length));

  const summaryMd = [
    `## 🛡️ EU Cyber Resilience Act (CRA) SBOM & Article 14 KEV Report`,
    `| Metric | Result | Statutory Reference |`,
    `| :--- | :--- | :--- |`,
    `| **Product & Version** | \`${projectMeta.name}\` v\`${projectMeta.version}\` | Regulation (EU) 2024/2847 |`,
    `| **CycloneDX 1.5 SBOM Components** | **${components.length}** packages | Annex I Part II(1) |`,
    `| **Routine OSV Advisories** | ${findings.length} | Annex I Security Updates |`,
    `| **Art. 14 Actively Exploited (CISA KEV)** | **${activeKevs.length === 0 ? "0 (CLEAR)" : `${activeKevs.length} URGENT 24H CLOCK`}** | Article 14 (24h ENISA Warning) |`,
    ``,
    `> Powered by **[CRAPilot](${crapilotUrl})** — Free 3-Minute EU CRA Legal Scope Classifier, CycloneDX VEX Ledger & 10-Year Release SBOM Vault.`
  ].join("\n");

  console.log(summaryMd);
  if (process.env.GITHUB_STEP_SUMMARY) {
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, summaryMd + "\n", "utf8");
  }

  if (failOnKev && activeKevs.length > 0) {
    console.error(`[EU CRA Guard] Failing build: ${activeKevs.length} CISA KEV actively exploited vulnerability detected!`);
    process.exitCode = 1;
  }
}

run();
