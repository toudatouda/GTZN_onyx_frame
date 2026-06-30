from collections.abc import Sequence

from sqlalchemy import nulls_last
from sqlalchemy import select
from sqlalchemy.orm import Session

from onyx.db.enums import PlatformUserBindStatus
from onyx.db.enums import SSOUserBindMethod
from onyx.db.models import OrgContactList
from onyx.db.models import PlatformUser
from onyx.db.models import SSOUserBinding


def get_sso_user_binding_by_user_no(
    user_no: str,
    db_session: Session,
) -> SSOUserBinding | None:
    stmt = select(SSOUserBinding).where(SSOUserBinding.user_no == user_no)
    return db_session.scalar(stmt)


def get_org_contacts_by_name(
    name: str,
    db_session: Session,
) -> Sequence[OrgContactList]:
    stmt = (
        select(OrgContactList)
        .where(OrgContactList.name == name)
        .order_by(
            nulls_last(OrgContactList.department_sort),
            nulls_last(OrgContactList.person_sort),
            OrgContactList.id,
        )
    )
    return db_session.scalars(stmt).all()


def get_org_contact_by_natural_key(
    *,
    name: str,
    mobile: str | None,
    department_name: str,
    org_path: str,
    job_title: str,
    db_session: Session,
) -> OrgContactList | None:
    stmt = select(OrgContactList).where(
        OrgContactList.name == name,
        OrgContactList.mobile == mobile,
        OrgContactList.department_name == department_name,
        OrgContactList.org_path == org_path,
        OrgContactList.job_title == job_title,
    )
    return db_session.scalar(stmt)


def upsert_platform_user(
    *,
    name_key: str,
    display_name: str,
    bind_status: PlatformUserBindStatus,
    db_session: Session,
) -> PlatformUser:
    platform_user = db_session.get(PlatformUser, name_key)
    if platform_user is None:
        platform_user = PlatformUser(
            name_key=name_key,
            display_name=display_name,
            bind_status=bind_status,
        )
        db_session.add(platform_user)
        db_session.flush()
        return platform_user

    platform_user.display_name = display_name
    platform_user.bind_status = bind_status
    db_session.flush()
    return platform_user


def create_sso_user_binding(
    *,
    user_no: str,
    name_key: str,
    user_name: str,
    contact_id: int | None,
    bind_method: SSOUserBindMethod,
    bind_note: str | None,
    db_session: Session,
) -> SSOUserBinding:
    binding = SSOUserBinding(
        user_no=user_no,
        name_key=name_key,
        user_name=user_name,
        contact_id=contact_id,
        bind_method=bind_method,
        bind_note=bind_note,
    )
    db_session.add(binding)
    db_session.flush()
    return binding
