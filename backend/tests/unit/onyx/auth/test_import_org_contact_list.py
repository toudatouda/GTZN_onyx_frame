from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from onyx.db.models import OrgContactList


@pytest.fixture
def sqlite_session() -> Any:
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        connection.execute(
            text(
                """
                CREATE TABLE org_contact_list (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    company_name TEXT NOT NULL,
                    department_name TEXT NOT NULL,
                    org_path TEXT NOT NULL,
                    name TEXT NOT NULL,
                    job_title TEXT NOT NULL,
                    mobile TEXT,
                    office_phone TEXT,
                    email TEXT,
                    office_room TEXT,
                    department_sort INTEGER,
                    person_sort INTEGER
                )
                """
            )
        )
    session_factory = sessionmaker(bind=engine)
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def test_import_is_idempotent(sqlite_session: Any, tmp_path: Path) -> None:
    seed_file = tmp_path / "org_contact_list.sql"
    seed_file.write_text(
        """
INSERT INTO org_contact_list
(company_name, department_name, org_path, name, job_title, mobile, office_phone, email, office_room, department_sort, person_sort)
VALUES
('Company A','Dept A','Company A/Dept A','Alpha','Role A','100',NULL,'before@example.com',NULL,1,1);
""".strip(),
        encoding="utf-8",
    )

    from scripts.import_org_contact_list import import_org_contact_list

    first_count = import_org_contact_list(seed_file, sqlite_session)
    sqlite_session.commit()

    seed_file.write_text(
        """
INSERT INTO org_contact_list
(company_name, department_name, org_path, name, job_title, mobile, office_phone, email, office_room, department_sort, person_sort)
VALUES
('Company A','Dept A','Company A/Dept A','Alpha','Role A','100',NULL,'after@example.com',NULL,1,1);
""".strip(),
        encoding="utf-8",
    )

    second_count = import_org_contact_list(seed_file, sqlite_session)
    sqlite_session.commit()

    rows = sqlite_session.query(OrgContactList).all()

    assert first_count == 1
    assert second_count == 1
    assert len(rows) == 1
    assert rows[0].email == "after@example.com"


def test_import_preserves_duplicate_name_multi_position_rows(
    sqlite_session: Any, tmp_path: Path
) -> None:
    seed_file = tmp_path / "org_contact_list.sql"
    seed_file.write_text(
        """
INSERT INTO org_contact_list
(company_name, department_name, org_path, name, job_title, mobile, office_phone, email, office_room, department_sort, person_sort)
VALUES
('Company A','Dept A','Company A/Dept A','Shared Name','Role A','200',NULL,NULL,NULL,1,1),
('Company A','Dept B','Company A/Dept B','Shared Name','Role B','200',NULL,NULL,NULL,2,1);
""".strip(),
        encoding="utf-8",
    )

    from scripts.import_org_contact_list import import_org_contact_list

    import_count = import_org_contact_list(seed_file, sqlite_session)
    sqlite_session.commit()

    rows = (
        sqlite_session.query(OrgContactList)
        .order_by(OrgContactList.department_sort, OrgContactList.person_sort)
        .all()
    )

    assert import_count == 2
    assert len(rows) == 2
    assert {(row.department_name, row.job_title) for row in rows} == {
        ("Dept A", "Role A"),
        ("Dept B", "Role B"),
    }
