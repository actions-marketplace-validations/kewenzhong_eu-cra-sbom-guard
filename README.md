# EU CRA CycloneDX SBOM & CISA KEV Guard (GitHub Action)

Zero-dependency GitHub Action for **Electron, Tauri, Rust, Node.js, Python, and Go** commercial software makers preparing for the **EU Cyber Resilience Act (Regulation (EU) 2024/2847)**:

- **CycloneDX 1.5 Machine-Readable SBOM** (`sbom.cdx.json`) per CRA Annex I Part II(1)
- **Article 14 24-Hour Active-Exploit Gate**: Cross-checks your dependencies against live **OSV.dev** + **CISA Known Exploited Vulnerabilities (KEV)** so you only block releases on *actively exploited* threats (instead of drowning in low-impact static CVE noise!)
- **RFC 9116 `/.well-known/security.txt`** auto-generator per CRA Article 13(6)
- **Optional 10-Year Cloud Vault & Public EU Buyer Trust Page**: Pass a `crapilot-api-key` from **[CRAPilot](https://crapilot.dpdns.org)** to archive every GitHub Release SBOM for 10 years (CRA Art. 13(13)) and host a shareable EU B2B Buyer Trust Center.

> **Not sure if the EU Cyber Resilience Act applies to your app, plugin, or SaaS?**  
> Run the free, zero-login **[3-Minute EU CRA Legal Scope & Exemption Classifier →](https://crapilot.dpdns.org)**

---

## Quick Start (`.github/workflows/eu-cra.yml`)

```yaml
name: EU CRA SBOM & Article 14 KEV Guard

on:
  push:
    branches: [main]
  release:
    types: [published]

jobs:
  cra-compliance:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Generate CycloneDX 1.5 SBOM & Check Active Exploits
        uses: kewenzhong/eu-cra-sbom-guard@v1.0.0
        with:
          path: "."
          export-dir: "./cra-compliance-artifacts"
          security-email: "security@yourdomain.eu"
          fail-on-kev: "true"
          # Optional: Archive 10-year release SBOMs & receive 24h Slack/Email KEV alerts
          # crapilot-api-key: ${{ secrets.CRAPILOT_API_KEY }}

      - name: Upload CRA Compliance Bundle
        uses: actions/upload-artifact@v4
        with:
          name: eu-cra-sbom-bundle
          path: ./cra-compliance-artifacts/
```

## License
MIT
