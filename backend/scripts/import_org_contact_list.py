import ast
import os
import re
import sys
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

parent_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(parent_dir)

from onyx.db.engine.sql_engine import SqlEngine  # noqa: E402
from onyx.db.engine.sql_engine import get_session_with_current_tenant  # noqa: E402
from onyx.db.models import OrgContactList  # noqa: E402
from onyx.db.oa_sso import get_org_contact_by_natural_key  # noqa: E402

_INSERT_PATTERN = re.compile(
    r"INSERT\s+INTO\s+org_contact_list\s*\((?P<columns>.*?)\)\s*VALUES\s*(?P<values>.*?);",
    re.IGNORECASE | re.DOTALL,
)
_NULL_PATTERN = re.compile(r"\bNULL\b")

_NATURAL_KEY_FIELDS = (
    "name",
    "mobile",
    "department_name",
    "org_path",
    "job_title",
)
_UPDATE_FIELDS = (
    "company_name",
    "office_phone",
    "email",
    "office_room",
    "department_sort",
    "person_sort",
)


def _extract_insert_payload(sql_text: str) -> tuple[list[str], list[tuple[Any, ...]]]:
    match = _INSERT_PATTERN.search(sql_text)
    if match is None:
        raise ValueError("Could not find org_contact_list INSERT payload")

    columns = [column.strip() for column in match.group("columns").split(",")]
    values_literal = "[" + _NULL_PATTERN.sub("None", match.group("values").strip()) + "]"
    rows = ast.literal_eval(values_literal)
    if not isinstance(rows, list):
        raise ValueError("Expected VALUES payload to parse into a list")

    parsed_rows: list[tuple[Any, ...]] = []
    for row in rows:
        if not isinstance(row, tuple):
            raise ValueError("Expected each VALUES row to be a tuple")
        if len(row) != len(columns):
            raise ValueError("VALUES row length does not match column list")
        parsed_rows.append(row)

    return columns, parsed_rows


def _row_dicts_from_sql(sql_text: str) -> list[dict[str, Any]]:
    columns, rows = _extract_insert_payload(sql_text)
    return [dict(zip(columns, row, strict=True)) for row in rows]


def _upsert_contact(row: dict[str, Any], db_session: Session) -> OrgContactList:
    contact = get_org_contact_by_natural_key(
        name=row["name"],
        mobile=row["mobile"],
        department_name=row["department_name"],
        org_path=row["org_path"],
        job_title=row["job_title"],
        db_session=db_session,
    )
    if contact is None:
        contact = OrgContactList(**row)
        db_session.add(contact)
        db_session.flush()
        return contact

    for field in _UPDATE_FIELDS:
        setattr(contact, field, row[field])
    db_session.flush()
    return contact


def import_org_contact_list(
    sql_file: str | Path,
    db_session: Session,
) -> int:
    sql_text = Path(sql_file).read_text(encoding="utf-8")
    rows = _row_dicts_from_sql(sql_text)
    for row in rows:
        _upsert_contact(row, db_session)
    return len(rows)


def main(sql_file: str | Path | None = None) -> int:
    target_file = Path(
        sql_file or Path(parent_dir).parent / "plans" / "org_contact_list_postgres.sql"
    )
    SqlEngine.init_engine(pool_size=1, max_overflow=0)
    with get_session_with_current_tenant() as db_session:
        imported = import_org_contact_list(target_file, db_session)
        db_session.commit()
    print(f"Imported {imported} org contacts from {target_file}")
    return imported


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else None)
