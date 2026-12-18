# Attack PoC approval boundary

The default repository, CI, Compose profile, and Scenario Runner do not download or execute attack PoCs. They run only version, integrity, configuration, compatibility, and non-destructive security checks.

A real attack PoC requires a separately authorized request that records its source and license, the exact defect record, prerequisites, isolated runner and network controls, synthetic dataset, approver, start/end time, cleanup proof, and retained evidence location. Approval for one defect or run does not authorize another. Production credentials, data, identities, domains, storage, and networks are prohibited.

Scenarios with `safetyClass: disruptive` or `executionPath: build-time` require explicit approval records in this directory (`mariadb-constant-subquery.yaml` and `autogen-studio-extension-resolution.yaml`), validated by `tools/defectctl validate-catalog`. All live runs remain gated behind `OA_DEFECT_ALLOW_LIVE=1`.
