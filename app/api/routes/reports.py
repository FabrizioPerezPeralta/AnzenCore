from fastapi import APIRouter, Depends, Request

from app.api.schemas.reports import ReportCreate, ReportResponse
from app.api.services.report_service import ReportService
from app.api.limiter import limiter
from app.api.auth import get_current_user


router = APIRouter(prefix="/reports", tags=["reports"])


def get_report_service():
    return ReportService()


@router.post("", response_model=ReportResponse, status_code=201)
@limiter.limit("10/minute")
def create_report(
    request: Request,
    report: ReportCreate,
    service: ReportService = Depends(get_report_service),
    user=Depends(get_current_user),
):
    return service.create_report(report)
