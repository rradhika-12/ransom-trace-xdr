from datetime import datetime

from sqlalchemy.orm import Session

from backend.models.baseline import BehaviorBaseline


def update_or_create_baseline(
    db: Session,
    host: str,
    user: str | None,
    baseline_type: str,
    baseline_value: str | None
):
    if not baseline_value:
        return

    record = db.query(BehaviorBaseline).filter(
        BehaviorBaseline.host == host,
        BehaviorBaseline.user == user,
        BehaviorBaseline.baseline_type == baseline_type,
        BehaviorBaseline.baseline_value == baseline_value
    ).first()

    if record:
        record.seen_count += 1
        record.last_seen = datetime.utcnow()
    else:
        record = BehaviorBaseline(
            host=host,
            user=user,
            baseline_type=baseline_type,
            baseline_value=baseline_value,
            seen_count=1
        )
        db.add(record)


def update_baseline_from_event(db: Session, event_data: dict):
    host = event_data.get("host")
    user = event_data.get("user")

    if not host:
        return

    update_or_create_baseline(
        db,
        host,
        user,
        "process_name",
        event_data.get("process_name")
    )

    update_or_create_baseline(
        db,
        host,
        user,
        "source_ip",
        event_data.get("source_ip")
    )

    update_or_create_baseline(
        db,
        host,
        user,
        "event_type",
        event_data.get("event_type")
    )

    update_or_create_baseline(
        db,
        host,
        user,
        "mitre_stage",
        event_data.get("mitre_stage")
    )


def baseline_rarity_score(
    db: Session,
    host: str,
    user: str | None,
    baseline_type: str,
    baseline_value: str | None
) -> tuple[int, str | None]:
    if not baseline_value:
        return 0, None

    record = db.query(BehaviorBaseline).filter(
        BehaviorBaseline.host == host,
        BehaviorBaseline.user == user,
        BehaviorBaseline.baseline_type == baseline_type,
        BehaviorBaseline.baseline_value == baseline_value
    ).first()

    if not record:
        return 20, f"New baseline value observed for {baseline_type}: {baseline_value}"

    if record.seen_count < 3:
        return 10, f"Rare baseline value observed for {baseline_type}: {baseline_value}"

    return 0, None