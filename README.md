# ChainRecon

**ChainRecon** is a modular, multi-stage reconnaissance and vulnerability discovery platform designed to map attack surfaces, identify security misconfigurations, and correlate related findings.

## Features

- **Asset Discovery:** Subdomain enumeration, DNS resolution, HTTP/HTTPS probing, service discovery and technology fingerprinting.
- **Misconfiguration Detection:** Identifies exposed files, insecure configurations, weak security headers, cookie issues, CORS misconfigurations, debug interfaces and other security weaknesses.
- **Finding Correlation:** Groups related security findings to highlight potential attack chains.
- **Unified Reporting:** Generates JSON and standalone HTML reports.
- **Scope Enforcement:** Uses explicit authorization, target validation and conservative network request policies.

## Project Status

| Stage | Description | Status |
|---|---|---|
| Stage 1 | Asset Discovery | Completed |
| Stage 2 | Misconfiguration Detection | Completed |
| Stage 3 | Finding Correlation | Completed |
| Stage 4 | Unified JSON and HTML Reporting | Completed |

## Requirements

- Linux (initially developed and tested on Ubuntu 24.04 / WSL2)
- Python 3.12 or newer
- pip or pipx
- Internet connectivity for external discovery sources, where applicable

Optional external tools:

- [Nmap](https://nmap.org/) — ChainRecon can consume an existing `nmap_results.xml` file for service enrichment. ChainRecon does not execute Nmap itself.
- [Subfinder](https://github.com/projectdiscovery/subfinder) — optional subdomain enumeration. If unavailable, the Subfinder discovery step is skipped.

These tools are optional and should be installed separately.

## Installation

### Option 1: Install using pipx (recommended)

Clone the repository:

```bash
git clone https://github.com/Amykhanduja/ChainRecon.git
cd ChainRecon
```

Install using pipx:

```bash
pipx install .
```

The `chainrecon` command will then be available in your terminal.

### Option 2: Install inside a virtual environment

```bash
git clone https://github.com/Amykhanduja/ChainRecon.git
cd ChainRecon

python3 -m venv .venv
source .venv/bin/activate

python -m pip install .
```

### Option 3: Use Docker (prebuilt image)

Docker allows you to run ChainRecon without installing Python or its dependencies on the host.

Requirements:

- Docker Engine
- Docker CLI

Pull the published image:

```bash
docker pull ghcr.io/amykhanduja/chainrecon:latest
```

Verify the image:

```bash
docker run --rm ghcr.io/amykhanduja/chainrecon:latest --version
docker run --rm ghcr.io/amykhanduja/chainrecon:latest --help
```

#### Persistent output storage

Create a Docker volume to preserve scan results between container runs:

```bash
docker volume create chainrecon-data
```

Run ChainRecon with the persistent volume:

```bash
docker run --rm \
  -v chainrecon-data:/app/data \
  ghcr.io/amykhanduja/chainrecon:latest \
  --target example.com \
  --authorized-domains example.com
```

Replace `example.com` with a target for which you have explicit authorization.

The generated files remain in the `chainrecon-data` volume after the container exits.

#### Using a configuration file

Mount a host configuration file into the container as read-only:

```bash
docker run --rm \
  -v chainrecon-data:/app/data \
  -v "$PWD/config.json:/app/config.json:ro" \
  ghcr.io/amykhanduja/chainrecon:latest \
  --config /app/config.json
```

Ensure the configuration file contains the required explicit authorization settings.

#### Docker security

The published image runs as a non-root user.

For additional runtime restrictions, use:

```bash
docker run --rm \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -v chainrecon-data:/app/data \
  ghcr.io/amykhanduja/chainrecon:latest \
  --help
```

Only `/app/data` is mounted as persistent writable storage. The container does not require privileged mode or host networking for ordinary operation.

#### Docker networking and local labs

Docker containers use their own network namespace. Inside a container, `localhost` refers to the container itself, not the Docker host or another virtual machine.

For local laboratory targets:

- Ensure the target service is reachable from the container's network.
- Configure Docker networking explicitly when accessing services running on the host or another VM.
- Use the appropriate reachable target address instead of assuming `localhost` will work.
- Configure ChainRecon's authorized domains, authorized IPs and local-lab networks to match the intended target.
- Do not disable scope enforcement or TLS verification to solve connectivity problems.

Docker network reachability does not automatically grant ChainRecon authorization to scan a target.

### Option 4: Build using Docker Compose

To build the image from the cloned repository:

```bash
git clone https://github.com/Amykhanduja/ChainRecon.git
cd ChainRecon
```

Build:

```bash
docker compose build
```

Verify:

```bash
docker compose run --rm chainrecon --help
```

Run an authorized assessment:

```bash
docker compose run --rm chainrecon \
  --target example.com \
  --authorized-domains example.com
```

The Compose configuration mounts the local `./data` directory to `/app/data`, so generated results remain available on the host.

### Verify installation

For Python or pipx installations:

```bash
chainrecon --version
chainrecon --help
```

For Docker installations:

```bash
docker run --rm ghcr.io/amykhanduja/chainrecon:latest --version
```

## Usage

### Basic execution

For an explicitly authorized domain:

```bash
chainrecon --target example.com --authorized-domains example.com
```

### Using a configuration file

```bash
chainrecon --config config.json
```

### Local lab testing

```bash
chainrecon --target localhost --local-lab
```

### Authorized IP range

```bash
chainrecon --target 192.168.1.100 \
  --authorized-ips 192.168.1.0/24 \
  --local-lab
```

## Authorization and Scope

**Only scan systems for which you have explicit authorization.**

ChainRecon uses explicit scope configuration to restrict target access. Targets outside the authorized scope should not be scanned.

- Specify authorized domains using `--authorized-domains`.
- Specify authorized IP addresses or CIDR ranges using `--authorized-ips`.
- Use `--local-lab` for permitted local laboratory targets.
- Do not assume that discovering a hostname grants permission to scan it.

Docker does not bypass ChainRecon's authorization and scope enforcement. Container networking and local-lab configuration must also permit access to the intended target.

## Output

ChainRecon generates structured output files:

| Output | Default path |
|---|---|
| Asset discovery | `data/assets/asset_list.json` |
| Findings | `data/findings/findings.json` |
| Correlations | `data/correlations/correlations.json` |
| Unified JSON report | `data/reports/report.json` |
| HTML report | `data/reports/report.html` |

Output paths can be customized using the corresponding CLI arguments:

```bash
chainrecon --help
```

Relative output paths are resolved against the current working directory.

## Development

Clone the repository and create a virtual environment:

```bash
git clone https://github.com/Amykhanduja/ChainRecon.git
cd ChainRecon

python3 -m venv .venv
source .venv/bin/activate

python -m pip install -e .
```

Run the test suite:

```bash
python -m pytest -q
```

## Technology Stack

- Python
- Requests / HTTP and TLS handling
- Cryptography
- DNS resolution
- Nmap XML parsing
- JSON and HTML reporting
- Pytest

## License

License information will be added when the project license is finalized.

## Disclaimer

ChainRecon is intended for authorized security assessments, defensive security research and controlled laboratory environments.

The author is not responsible for unauthorized use or damage resulting from misuse of this software.
