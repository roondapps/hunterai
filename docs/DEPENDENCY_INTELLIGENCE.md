# Dependency Intelligence

HunterAI extracts exact, version-pinned dependency metadata from common manifests and lockfiles without installing packages or running build tools.

## Supported ecosystems

- PyPI: requirements.txt, pyproject.toml, Pipfile.lock, poetry.lock
- npm: package.json and package-lock.json
- Maven: pom.xml, pom.properties, and Gradle dependency/lock declarations
- Go modules: go.mod
- Rust: Cargo.lock
- RubyGems: Gemfile.lock
- Packagist: composer.lock

Only exact versions are emitted to the CycloneDX 1.5 component inventory. Ranges, wildcards, dynamic versions, unresolved Maven properties, and floating Gradle versions are skipped rather than guessed. Duplicate package URLs are merged with their manifest evidence paths.

## Optional OSV.dev lookup

The user must explicitly enable OSV lookup. HunterAI submits at most 200 versioned package URLs to OSV.dev querybatch. It then retrieves full advisory records for a bounded set of matched vulnerability IDs. The request is limited to package metadata; source code and archive bytes are never sent.

The query uses versioned PURLs without a separate version field, following OSV's API contract. The batch endpoint returns vulnerability identifiers and modification metadata; full advisory detail is retrieved from the vulnerability detail endpoint. Results are marked partial when component, pagination, or detail limits are reached.

## Review requirements

- An OSV match is a candidate advisory, not proof that the application is vulnerable.
- Confirm exact package identity, version range, dependency reachability, platform, build profile, and vendor backports.
- Lockfiles are more reliable than broad version ranges in manifests.
- Unsupported package managers and dynamic version declarations are not inferred.
- No packages are installed, built, or executed by the analysis workflow.
