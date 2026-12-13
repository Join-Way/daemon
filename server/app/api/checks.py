"""Admin endpoints for agentless site checks and alerts."""

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import case, delete, func, select

from app.db import Session
from app.models import Alert, Check, CheckResult
from app.schemas import AlertList, AlertOut, CheckCreate, CheckList, CheckOut
from app.security import SettingsDep, require_admin

router = APIRouter(tags=["checks"], dependencies=[Depends(require_admin)])

ALERT_KINDS_FOR_CHECK = ("site_down", "cert_expiring", "domain_expiring")


@router.get("/checks")
async def list_checks(session: Session) -> CheckList:
    since = datetime.now(UTC) - timedelta(hours=24)
    uptime = (
        select(
            CheckResult.check_id,
            (100.0 * func.avg(case((CheckResult.ok, 1.0), else_=0.0))).label("uptime"),
        )
        .where(CheckResult.checked_at >= since)
        .group_by(CheckResult.check_id)
        .subquery()
    )
    rows = await session.execute(
        select(Check, uptime.c.uptime)
        .outerjoin(uptime, uptime.c.check_id == Check.id)
        .order_by(Check.name, Check.id)
    )
    checks = []
    for check, up in rows:
        out = CheckOut.model_validate(check)
        out.uptime_24h = round(float(up), 2) if up is not None else None
        checks.append(out)
    return CheckList(checks=checks)


@router.post("/checks", status_code=status.HTTP_201_CREATED)
async def create_check(body: CheckCreate, session: Session) -> CheckOut:
    check = Check(
        name=body.name.strip(),
        url=str(body.url),
        interval_seconds=body.interval_seconds,
        status="pending",
        consecutive_failures=0,
    )
    session.add(check)
    await session.commit()
    await session.refresh(check)
    return CheckOut.model_validate(check)


@router.delete("/checks/{check_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_check(check_id: uuid.UUID, session: Session) -> Response:
    check = await session.get(Check, check_id)
    if check is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "check not found")
    # Drop its alerts silently: a deleted check must not send "resolved" messages.
    await session.execute(
        delete(Alert).where(Alert.key.in_([f"{k}:{check_id}" for k in ALERT_KINDS_FOR_CHECK]))
    )
    await session.delete(check)
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/alerts")
async def list_alerts(session: Session, settings: SettingsDep, open_only: bool = True) -> AlertList:
    query = select(Alert).order_by(Alert.opened_at.desc()).limit(200)
    if open_only:
        query = query.where(Alert.resolved_at.is_(None))
    alerts = (await session.scalars(query)).all()
    return AlertList(
        alerts=[AlertOut.model_validate(a) for a in alerts],
        telegram_enabled=settings.telegram_enabled,
    )
