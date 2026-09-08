# ChainRecon

ChainRecon is a modular, multi-stage reconnaissance and vulnerability discovery pipeline. 

## Stage 1: Asset Discovery (Completed)
The Stage 1 pipeline establishes a consolidated attack surface map using offline data processing and conservative remote probing.

### Components:
* **Subdomain Discovery**: Enumerates hostnames using Subfinder, crt.sh, and Wayback Machine.
* **Normalization & DNS**: Filters out-of-scope assets and performs IPv4 resolution.
* **HTTP/HTTPS Probing**: Safely determines web service availability.
* **Service Discovery**: Parses offline Nmap XML output (`nmap_results.xml`) to enrich assets with port and service data.
* **Web Technology Fingerprinting**: Offline pattern matching and safe HTTP retrieval to fingerprint server/framework stacks.
* **TLS Checking**: Collects X.509 certificate metadata using non-validating secure wrappers.
* **Cloud Storage Checks**: Safely identifies AWS S3, Azure Blob, and GCS endpoints using non-destructive HEAD requests to determine public accessibility.

### Output
The discovery engine outputs a normalized JSON schema to `data/assets/asset_list.json`.

## Usage
Run the pipeline:
```bash
python3 backend/main.py
```
