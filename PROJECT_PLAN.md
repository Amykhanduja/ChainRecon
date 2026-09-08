# ChainRecon — Project Plan

## 1. Project Overview

**ChainRecon** is an automated security assessment framework designed to discover internet-facing assets, identify common security misconfigurations, and correlate related findings into realistic attack chains.

The main focus of the project is not simply finding individual vulnerabilities. The key goal is to automatically understand how multiple security findings can be connected and how their combination can increase the overall security impact.

---

## 2. Problem Statement

Existing security scanners can identify many individual issues, but their output is usually a flat list of findings.

For example:

- Exposed `.git` directory
- Credential indicator
- Admin panel
- Weak security configuration

An analyst still needs to manually determine whether these findings can be connected into a meaningful attack path.

ChainRecon aims to automate this correlation process using predefined, explainable rules.

---

## 3. Main Objectives

ChainRecon will:

1. Discover internet-facing assets from a root domain.
2. Identify common security misconfigurations on discovered assets.
3. Store findings in a structured format.
4. Correlate related findings into possible attack chains.
5. Score and prioritize the discovered attack chains.
6. Explain why findings form a chain.
7. Provide security impact and remediation recommendations.
8. Present the results through a web dashboard.
9. Maintain traceability from an attack chain back to the exact findings and evidence.

---

## 4. Technology Stack

We will use only technologies that are already known and agreed for this project.

### Core Technologies

- **Python** — main backend, scanning logic, correlation engine, scoring, orchestration
- **Bash** — execution of Linux/security commands and external CLI tools
- **React** — frontend/dashboard
- **JavaScript** — frontend functionality
- **CSS** — dashboard styling
- **JSON** — communication and data exchange between project stages

### Security Tools

Existing security CLI tools may be called from Python/Bash where required, such as:

- Nmap
- curl
- dig
- OpenSSL
- Other approved command-line security tools when needed

### Technologies Not Planned

The project will not introduce unnecessary frameworks or technologies such as:

- Flask
- Django
- FastAPI
- Express/Node.js backend
- TypeScript
- Go
- Java
- PHP
- MongoDB
- PostgreSQL
- Kubernetes
- Terraform
- Elasticsearch
- Neo4j
- Machine-learning/AI frameworks

---

## 5. Overall Architecture

ChainRecon will use a four-stage pipeline:

```text
                    Root Domain
                         |
                         v
              +---------------------+
              |  Stage 1: Asset     |
              |     Discovery       |
              +---------------------+
                         |
                         v
                  asset_list.json
                         |
                         v
              +---------------------+
              |  Stage 2:           |
              | Misconfiguration    |
              |     Scanner         |
              +---------------------+
                         |
                         v
                   findings.json
                         |
                         v
              +---------------------+
              |  Stage 3: Attack    |
              | Chain Correlation    |
              +---------------------+
                         |
                         v
                attack_chains.json
                         |
                         v
              +---------------------+
              |  Stage 4: Dashboard |
              |    & Reporting      |
              +---------------------+
```

Each stage will produce structured JSON output that becomes the input for the next stage.

---

# 6. Stage 1 — Asset Discovery

## Goal

Discover assets that are associated with the target root domain and identify useful information about them.

## Planned Activities

- Subdomain discovery
- Certificate transparency discovery
- Historical URL discovery where appropriate
- DNS resolution
- Environment classification
- Basic network/service discovery
- Web technology identification
- TLS/security checks
- Cloud storage exposure checks where applicable

## Expected Output

```text
asset_list.json
```

This file will contain structured information about discovered assets.

Example information:

- Domain/subdomain
- IP address
- Port
- Service
- Environment
- Web technology
- TLS information
- Asset status
- Discovery source

---

# 7. Stage 2 — Misconfiguration Scanner

## Goal

Check discovered assets for common security misconfigurations.

The scanner will focus on **safe, non-destructive existence checks**.

## Planned Checks

Initial checks include:

- `EXPOSED_GIT`
- `EXPOSED_ENV`
- `DIRECTORY_LISTING`
- `MISSING_SECURITY_HEADER`
- `VERBOSE_ERROR`
- `ADMIN_PANEL`
- `CORS_MISCONFIG`
- `INSECURE_COOKIE`
- `DANGEROUS_HTTP_METHOD`
- `WEAK_TLS`
- `EXPOSED_API_DOCS`

Additional checks may be added if they are useful for attack-chain correlation.

## Important Safety Rule

The scanner will identify whether a weakness or exposed resource exists.

It will **not**:

- Extract secrets
- Use discovered credentials
- Perform password cracking
- Perform credential spraying
- Obtain reverse shells
- Exploit systems
- Perform destructive actions

## Expected Output

```text
findings.json
```

Each finding should contain enough information to understand:

- What was found
- Where it was found
- Severity
- Confidence
- Evidence
- Asset involved
- Finding type

---

# 8. Stage 3 — Attack-Chain Correlation Engine

## Goal

This is the main research contribution of ChainRecon.

Instead of treating findings as independent issues, the correlation engine will determine whether multiple findings can logically form an attack chain.

## Approach

The engine will be:

- Rule-based
- Explainable
- Deterministic
- Traceable

Rules will be stored as structured data rather than being hard-coded entirely into Python `if/else` statements.

## Example Correlation Rules

### Rule 1 — Exposed Git + Credential Indicator

```text
EXPOSED_GIT
      +
Credential Indicator
      =
Potential Credential Exposure Chain
```

### Rule 2 — Staging Environment + Weak Authentication

```text
STAGING_ENVIRONMENT
      +
WEAK_AUTHENTICATION
      =
Potential Staging Access Chain
```

### Rule 3 — Admin Panel + Credential Exposure

```text
ADMIN_PANEL
      +
Credential Exposure
      =
Potential Administrative Access Chain
```

### Rule 4 — Directory Listing + Sensitive File

```text
DIRECTORY_LISTING
      +
Sensitive File
      =
Potential Sensitive Information Exposure Chain
```

### Rule 5 — Verbose Error + Internal Information

```text
VERBOSE_ERROR
      +
Internal Hostname/Path
      =
Potential Information Disclosure Chain
```

### Rule 6 — Cloud Storage + Sensitive Artifact

```text
CLOUD_STORAGE_EXPOSURE
      +
Sensitive Artifact
      =
Potential Cloud Data Exposure Chain
```

More rules will be added during development and testing.

---

# 9. Attack-Chain Scoring

Each generated attack chain will receive a score based on factors such as:

- Finding severity
- Finding confidence
- Number of correlated findings
- Asset criticality
- Strength of the relationship between findings

The score will be used to prioritize chains.

The system should also explain why a chain received its score.

---

# 10. Explainability and Traceability

Every attack chain should be traceable back to its source findings.

The dashboard/report should be able to show:

```text
Attack Chain
     |
     +-- Correlation Rule
     |
     +-- Finding 1
     |      |
     |      +-- Evidence
     |
     +-- Finding 2
            |
            +-- Evidence
```

This makes the result understandable and auditable instead of producing an unexplained risk score.

---

# 11. Stage 4 — Dashboard and Reporting

## Goal

Create a React-based dashboard for viewing the results produced by the Python backend.

## Dashboard Information

The dashboard should display:

- Number of discovered assets
- Number of findings
- Findings by severity
- Attack chains
- Chain risk scores
- Affected assets
- Evidence
- Correlation rules
- Security impact
- Recommended remediation

The dashboard should focus on making the correlation results easy to understand.

---

# 12. Data Flow

The project will use JSON files as stage contracts.

```text
asset_list.json
       |
       v
findings.json
       |
       v
attack_chains.json
       |
       v
React Dashboard
```

This approach keeps every stage independently testable and makes debugging easier.

---

# 13. Testing Environment

A self-built intentionally vulnerable Docker lab will be used for testing.

The lab will contain controlled scenarios such as:

### Scenario A
No vulnerabilities.

Expected result:

```text
No attack chains
```

### Scenario B
Exposed Git only.

Expected result:

```text
Finding detected
No multi-finding attack chain
```

### Scenario C
Exposed Git + credential indicator.

Expected result:

```text
Attack chain detected
```

### Scenario D
Staging environment + weak authentication + admin panel.

Expected result:

```text
Multi-step attack chain detected
```

### Scenario E
Multiple unrelated findings.

Expected result:

```text
Findings detected
No incorrect correlation
```

---

# 14. Evaluation

The project will evaluate the scanner and correlation engine separately.

## Scanner Evaluation

Measure:

- Precision
- Recall
- F1-score

## Correlation Engine Evaluation

Measure:

- Correct attack chains detected
- Incorrect chains generated
- Precision
- Recall
- F1-score

The purpose is to determine whether ChainRecon can correctly distinguish meaningful relationships from unrelated findings.

---

# 15. Security and Ethical Scope

ChainRecon is intended for:

- Authorized security testing
- Local testing environments
- Intentionally vulnerable labs
- Systems where explicit permission has been provided

The project is **not** intended for:

- Internet-wide scanning
- Unauthorized exploitation
- Credential attacks
- Password cracking
- Reverse shells
- Active cloud exploitation
- Destructive testing
- Automated exploitation

The scanner should remain focused on reconnaissance, safe assessment, correlation, and reporting.

---

# 16. Development Roadmap

## Phase 1 — Project Foundation

- Create repository structure
- Define JSON schemas
- Define common data formats
- Create configuration system
- Set up logging

## Phase 2 — Asset Discovery

- Implement root-domain input
- Implement DNS discovery/resolution
- Add certificate transparency discovery
- Add historical URL discovery where required
- Add service discovery
- Generate `asset_list.json`

## Phase 3 — Misconfiguration Scanner

- Build scanner framework
- Implement initial checks
- Create finding schema
- Add evidence collection
- Generate `findings.json`

## Phase 4 — Correlation Engine

- Define rule format
- Implement correlation logic
- Create initial attack-chain rules
- Implement chain scoring
- Implement confidence handling
- Generate `attack_chains.json`

## Phase 5 — Dashboard

- Build React interface
- Display assets
- Display findings
- Display attack chains
- Display scores and evidence
- Display recommendations

## Phase 6 — Testing and Evaluation

- Build vulnerable Docker scenarios
- Run controlled tests
- Measure precision/recall/F1
- Test false correlations
- Improve correlation rules

## Phase 7 — Finalization

- Improve documentation
- Add screenshots
- Prepare final report
- Prepare project demonstration
- Clean and organize repository

---

# 17. Expected Final Workflow

The final user workflow should be approximately:

```text
User enters root domain
        |
        v
ChainRecon discovers assets
        |
        v
Assets are scanned
        |
        v
Misconfigurations are identified
        |
        v
Findings are correlated
        |
        v
Attack chains are generated
        |
        v
Chains are scored and explained
        |
        v
Results appear in dashboard/report
```

---

# 18. Main Research Contribution

The main contribution of ChainRecon is the **automated correlation of individual security findings into explainable attack chains**.

The project is therefore not intended to compete with established scanners purely on the number of vulnerabilities detected.

Instead, ChainRecon focuses on answering:

> **"Given the findings discovered on an asset, how can these findings logically combine into a realistic security attack chain?"**

The system should provide the reasoning, evidence, rule used, score, and recommended remediation for each generated chain.

---

# 19. Project Success Criteria

ChainRecon will be considered successful if it can:

- Reliably discover target assets.
- Detect the defined misconfigurations.
- Store findings consistently in JSON.
- Correctly correlate related findings.
- Avoid correlating unrelated findings.
- Produce explainable attack chains.
- Prioritize chains using a clear scoring method.
- Trace every chain back to evidence.
- Display results clearly in the dashboard.
- Demonstrate measurable performance in a controlled lab.

---

# 20. Current Development Rule

We will build ChainRecon **step by step**.

For every stage:

1. Design it.
2. Implement it.
3. Test it.
4. Verify its JSON output.
5. Connect it to the next stage.
6. Only then move forward.

We will not build the entire project at once.

The primary development priority is the **Attack-Chain Correlation Engine**, because this is the main research contribution of the project.
