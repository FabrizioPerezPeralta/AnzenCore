import requests

from app.api.config.settings import ApiSettings


def count_code_smells(code_smells):
    """Normalizes code_smells count from raw int or object representation."""
    if isinstance(code_smells, dict):
        return len(code_smells.get("smells", []))
    return code_smells


def extract_quality_metrics(data: dict) -> dict:
    """Extracts standard quality metrics dictionary from external quality response."""
    return {
        "proyecto": data.get("project_name"),
        "lineas_codigo": data.get("loc"),
        "complejidad": data.get("complexity"),
        "code_smells": count_code_smells(data.get("code_smells")),
    }


class ExternalQualityClient:
    def __init__(self, url=None, timeout=30):
        self.url = url or ApiSettings.anzen_external_url
        self.timeout = timeout

    def analizar_repo(self, repo_url):
        response = requests.post(
            self.url,
            files={"repo_url": (None, repo_url)},
            timeout=self.timeout,
        )
        response.raise_for_status()
        return response.json()

    analizar_repo_github = analizar_repo
