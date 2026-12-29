from app.api.services.external_quality_client import (
    ExternalQualityClient,
    count_code_smells,
    extract_quality_metrics,
)
from app.dashboard.config.settings import DashboardSettings


class AnzenApiClient(ExternalQualityClient):
    def __init__(self, url=None, timeout=60):
        super().__init__(url=url or DashboardSettings.anzen_external_url, timeout=timeout)
