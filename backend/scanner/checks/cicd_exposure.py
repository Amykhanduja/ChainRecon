import re
from backend.scanner.models import Finding
from backend.utils.http import safe_request
from backend.logger import get_logger

logger = get_logger("scanner.checks.cicd_exposure")

# List of common CI/CD configuration files and deployment/pipeline interfaces to check
CICD_PATHS = [
    # GitLab CI
    ".gitlab-ci.yml",
    ".gitlab-ci.yaml",
    # GitHub Actions
    ".github/workflows/ci.yml",
    ".github/workflows/build.yml",
    ".github/workflows/deploy.yml",
    ".github/workflows/main.yml",
    ".github/workflows/release.yml",
    # Jenkins
    "Jenkinsfile",
    "jenkinsfile",
    "jenkins.yml",
    "jenkins.yaml",
    # Azure DevOps
    "azure-pipelines.yml",
    "azure-pipelines.yaml",
    # CircleCI
    ".circleci/config.yml",
    ".circleci/config.yaml",
    # Travis CI
    ".travis.yml",
    ".travis.yaml",
    # Generic CI/CD
    "ci.yml",
    "ci.yaml",
    "build.yml",
    "build.yaml",
    "deploy.yml",
    "deploy.yaml",
    "pipeline.yml",
    "pipeline.yaml",
    # Docker
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "docker-compose.override.yml",
    "docker-compose.override.yaml",
    # Kubernetes
    "k8s/deployment.yaml",
    "k8s/deployment.yml",
    "kubernetes/deployment.yaml",
    "kubernetes/deployment.yml",
    "manifests/deployment.yaml",
    "manifests/deployment.yml",
    # Helm
    "Chart.yaml",
    "values.yaml",
    "values.yml",
    # ArgoCD
    "argocd/application.yaml",
    "argocd/application.yml",
    # Tekton
    ".tekton/pipeline.yaml",
    ".tekton/pipeline.yml",
]

# Signatures to look for in the response content to confirm it's a CI/CD config
CICD_SIGNATURES = [
    # GitLab CI
    "stages:",
    "jobs:",
    "script:",
    "variables:",
    "image:",
    "before_script:",
    "after_script:",
    "cache:",
    "artifacts:",
    "only:",
    "except:",
    "rules:",
    "needs:",
    # GitHub Actions
    "name:",
    "on:",
    "jobs:",
    "steps:",
    "uses:",
    "run:",
    "env:",
    "github.token",
    "secrets.",
    # Jenkins
    "pipeline {",
    "agent ",
    "stage ",
    "steps {",
    "post {",
    "environment {",
    "tools {",
    "options {",
    "triggers {",
    "parameters {",
    "Jenkinsfile",
    # Azure DevOps
    "trigger:",
    "pool:",
    "variables:",
    "stages:",
    "jobs:",
    "steps:",
    "task:",
    "script:",
    # CircleCI
    "version:",
    "executors:",
    "commands:",
    "workflows:",
    # Travis CI
    "language:",
    "services:",
    "install:",
    "before_install:",
    "script:",
    "after_script:",
    "deploy:",
    # Docker
    "FROM ",
    "COPY ",
    "RUN ",
    "CMD ",
    "ENTRYPOINT ",
    "EXPOSE ",
    "VOLUME ",
    "WORKDIR ",
    "ENV ",
    "ARG ",
    # Kubernetes / Helm
    "apiVersion:",
    "kind:",
    "metadata:",
    "spec:",
    "replicas:",
    "selector:",
    "template:",
    "containers:",
    "image:",
    "ports:",
    "resources:",
    "env:",
    "volumeMounts:",
    "volumes:",
    "serviceAccountName:",
    # Helm specific
    "chart:",
    "appVersion:",
    "dependencies:",
    # ArgoCD
    "argoproj.io",
    "Application",
    "source:",
    "destination:",
    "syncPolicy:",
    # Tekton
    "tekton.dev",
    "Pipeline",
    "Task",
    "PipelineRun",
    "TaskRun",
]
def _has_gitlab_ci_structure(content: str) -> bool:
    if not isinstance(content, str) or not content.strip():
        return False

    normalized = content.lstrip().lower()

    # Reject HTML and soft-404 responses.
    if (
        normalized.startswith(("<!doctype html", "<html", "<head", "<body"))
        or "<html" in normalized[:512]
    ):
        return False

    # Require actual GitLab pipeline structure:
    # stages + a top-level job + its indented script.
    return all(
        re.search(pattern, content, re.MULTILINE) is not None
        for pattern in (
            r"^stages\s*:",
            r"^[A-Za-z0-9_.-]+\s*:\s*$",
            r"^  script\s*:",
        )
    )
def _has_github_actions_structure(content: str) -> bool:
    if not isinstance(content, str) or not content.strip():
        return False

    normalized = content.lstrip().lower()

    if (
        normalized.startswith(("<!doctype html", "<html", "<head", "<body"))
        or "<html" in normalized[:512]
    ):
        return False

    patterns = (
        r"^jobs\s*:",
        r"^  [A-Za-z0-9_-]+\s*:",
        r"^    runs-on\s*:",
        r"^    steps\s*:",
        r"^      -\s*(uses|run)\s*:",
    )

    return all(
        re.search(pattern, content, re.MULTILINE) is not None
        for pattern in patterns
    )

def check_cicd_exposure(domain: str, web_info: dict, asset: dict) -> list:
    findings = []

    base_url = web_info.get("url") if isinstance(web_info, dict) else None
    if not isinstance(base_url, str) or not base_url.strip():
        logger.debug("Skipping CI/CD checks: missing or invalid base URL.")
        return findings

    app_config = web_info.get("app_config")
    if app_config is None:
        logger.warning("Skipping CI/CD checks: missing AppConfig.")
        return findings

    base_url = base_url.rstrip("/")

    for path in CICD_PATHS:
        check_url = f"{base_url}/{path}"
        try:
            resp = safe_request(
                check_url,
                "GET",
                timeout=5,
                app_config=app_config,
            )
            resp = safe_request(check_url, "GET", timeout=5)
            if resp and resp.get("status_code") == 200:
                # Check for meaningful content
                content_sample = resp.get("body", "")[:2048]
                if path.startswith(".gitlab-ci."):
                    is_cicd_config = _has_gitlab_ci_structure(content_sample)
                elif path.startswith(".github/workflows/"):
                    is_cicd_config = _has_github_actions_structure(content_sample)
                else:
                    is_cicd_config = any(
                        sig in content_sample for sig in CICD_SIGNATURES
                    )
                if is_cicd_config:
                     findings.append(
                        Finding(
                            finding_id="",  # Will be assigned by scanner
                            asset=domain,
                            url=check_url,
                            type="CICD_EXPOSURE",
                            severity="HIGH",
                            confidence="HIGH",
                            title="Publicly Accessible CI/CD Configuration File",
                            description=f"Publicly accessible CI/CD configuration file or pipeline definition detected at {check_url}.",
                            evidence={"path": path, "content_signature": "CI/CD configuration content detected"},
                            recommendation="Remove or restrict access to CI/CD configuration files. Ensure they are not served from the web root. Review for exposed secrets, tokens, or sensitive pipeline logic.",
                        )
                    )
        except Exception as e:
            logger.debug(f"Error checking {check_url}: {e}")

    return findings
