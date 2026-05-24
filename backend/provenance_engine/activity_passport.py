from datetime import datetime

from sqlalchemy.orm import Session

from backend.models.activity_passport import ActivityPassport


def update_activity_passport(
    db: Session,
    host: str,
    user: str | None,
    activity_type: str,
    activity_value: str | None
):

    if not activity_value:
        return

    current_hour = datetime.utcnow().hour

    existing = db.query(ActivityPassport).filter(
        ActivityPassport.host == host,
        ActivityPassport.user == user,
        ActivityPassport.activity_type == activity_type,
        ActivityPassport.activity_value == activity_value,
        ActivityPassport.activity_hour == current_hour
    ).first()

    if existing:
        existing.occurrence_count += 1
        existing.last_seen = datetime.utcnow()

    else:
        new_record = ActivityPassport(
            host=host,
            user=user,
            activity_type=activity_type,
            activity_value=activity_value,
            activity_hour=current_hour
        )

        db.add(new_record)


def evaluate_activity_passport(
    db: Session,
    event_data: dict
):

    host = event_data.get("host")
    user = event_data.get("user")

    process_name = event_data.get("process_name")

    current_hour = datetime.utcnow().hour

    result = {
        "passport_risk": 0,
        "reasons": []
    }

    if not host:
        return result

    existing = db.query(ActivityPassport).filter(
        ActivityPassport.host == host,
        ActivityPassport.user == user,
        ActivityPassport.activity_type == "process_name",
        ActivityPassport.activity_value == process_name,
        ActivityPassport.activity_hour == current_hour
    ).first()

    if not existing:
        result["passport_risk"] += 20

        result["reasons"].append(
            "Activity does not match normal behavioral rhythm for this endpoint/user/time window."
        )

    return result