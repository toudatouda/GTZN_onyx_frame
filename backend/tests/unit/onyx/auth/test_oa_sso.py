from typing import Any
from itertools import count

import jwt
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from onyx.auth.oa_sso import _AUTHORIZATION_CODES
from onyx.auth.oa_sso import _AUTHORIZE_STATES
from onyx.auth.oa_sso import bind_oa_userinfo
from onyx.auth.oa_sso import build_oidc_claims
from onyx.auth.oa_sso import issue_authorization_code
from onyx.auth.oa_sso import jwks
from onyx.auth.oa_sso import OAUserInfo
from onyx.auth.oa_sso import router
from onyx.db.enums import PlatformUserBindStatus
from onyx.db.enums import SSOUserBindMethod
from onyx.db.models import OrgContactList
from onyx.db.models import PlatformUser
from onyx.db.models import SSOUserBinding
from onyx.error_handling.exceptions import register_onyx_exception_handlers


_CONTACT_ID_SEQUENCE = count(1)


@pytest.fixture
def sqlite_session() -> Any:
    engine = create_engine("sqlite:///:memory:")
    for table in [
        OrgContactList.__table__,
        PlatformUser.__table__,
        SSOUserBinding.__table__,
    ]:
        table.create(engine)
    session_factory = sessionmaker(bind=engine)
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _make_contact(
    *,
    name: str,
    mobile: str | None,
    department_sort: int,
    person_sort: int,
    department_name: str = "部门",
) -> OrgContactList:
    return OrgContactList(
        id=next(_CONTACT_ID_SEQUENCE),
        company_name="公司",
        department_name=department_name,
        org_path=f"公司/{department_name}",
        name=name,
        job_title="岗位",
        mobile=mobile,
        department_sort=department_sort,
        person_sort=person_sort,
    )


def _oa_userinfo(
    *,
    user_no: str = "11111111",
    user_name: str = "张三",
    login_name: str = "zhangsan",
) -> OAUserInfo:
    return OAUserInfo.model_validate(
        {"userNo": user_no, "userName": user_name, "loginName": login_name}
    )


def test_bind_unique_name_auto_binds(sqlite_session: Any) -> None:
    sqlite_session.add(
        _make_contact(name="张三", mobile="13800000000", department_sort=1, person_sort=1)
    )
    sqlite_session.commit()

    result = bind_oa_userinfo(_oa_userinfo(), sqlite_session)

    assert result.status == PlatformUserBindStatus.BOUND
    assert result.name_key == "张三"
    assert result.bind_method == SSOUserBindMethod.AUTO_UNIQUE_NAME


def test_bind_same_mobile_multi_position_auto_binds(sqlite_session: Any) -> None:
    later_contact = _make_contact(
        name="同名员工",
        mobile="13900000000",
        department_sort=3,
        person_sort=1,
    )
    earlier_contact = _make_contact(
        name="同名员工",
        mobile="13900000000",
        department_sort=2,
        person_sort=1,
    )
    sqlite_session.add_all([later_contact, earlier_contact])
    sqlite_session.commit()

    result = bind_oa_userinfo(_oa_userinfo(user_name="同名员工"), sqlite_session)

    assert result.status == PlatformUserBindStatus.BOUND
    assert result.name_key == "同名员工"
    assert result.contact_id == earlier_contact.id
    assert result.bind_method == SSOUserBindMethod.AUTO_SAME_MOBILE_MULTI_POSITION


def test_bind_same_name_different_mobile_requires_manual(sqlite_session: Any) -> None:
    sqlite_session.add_all(
        [
            _make_contact(
                name="刘帆",
                mobile="13669615566",
                department_sort=3,
                person_sort=4,
                department_name="市场营销部",
            ),
            _make_contact(
                name="刘帆",
                mobile="17854172495",
                department_sort=9,
                person_sort=5,
                department_name="综合管理部",
            ),
        ]
    )
    sqlite_session.commit()

    result = bind_oa_userinfo(_oa_userinfo(user_name="刘帆"), sqlite_session)

    assert result.status == PlatformUserBindStatus.PENDING_MANUAL
    assert result.name_key == "刘帆"
    assert result.bind_method is None


def test_bind_missing_contact_denies_authorization(sqlite_session: Any) -> None:
    result = bind_oa_userinfo(_oa_userinfo(user_name="不存在"), sqlite_session)

    assert result.status == PlatformUserBindStatus.MISSING_CONTACT
    assert not result.is_bound


def test_existing_binding_wins_when_oa_user_name_changes(sqlite_session: Any) -> None:
    sqlite_session.add(
        _make_contact(name="张三", mobile="13800000000", department_sort=1, person_sort=1)
    )
    sqlite_session.commit()
    bind_oa_userinfo(_oa_userinfo(user_name="张三"), sqlite_session)

    result = bind_oa_userinfo(_oa_userinfo(user_name="李四"), sqlite_session)

    assert result.status == PlatformUserBindStatus.BOUND
    assert result.name_key == "张三"
    assert result.user_name == "张三"


def test_oidc_token_and_userinfo_round_trip() -> None:
    _AUTHORIZATION_CODES.clear()
    _AUTHORIZE_STATES.clear()
    import onyx.auth.oa_sso as oa_sso

    oa_sso._SIGNING_KEY_CACHE = None
    binding = bind_result()
    claims = build_oidc_claims(binding, "http://testserver/auth/oa-sso", "onyx")
    code = issue_authorization_code(claims)

    app = FastAPI()
    app.include_router(router)
    register_onyx_exception_handlers(app)

    client = TestClient(app, raise_server_exceptions=False)
    token_response = client.post(
        "/auth/oa-sso/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": "onyx",
        },
    )

    assert token_response.status_code == 200
    id_token = token_response.json()["id_token"]
    key = jwt.algorithms.RSAAlgorithm.from_jwk(jwks()["keys"][0])
    decoded = jwt.decode(
        id_token,
        key,
        algorithms=["RS256"],
        audience="onyx",
    )
    assert decoded["email"] == "11111111@oa.local"
    assert decoded["name_key"] == "张三"

    userinfo_response = client.get(
        "/auth/oa-sso/userinfo",
        headers={"Authorization": f"Bearer {id_token}"},
    )
    assert userinfo_response.status_code == 200
    assert userinfo_response.json()["name_key"] == "张三"


def bind_result() -> Any:
    return type(
        "Binding",
        (),
        {
            "is_bound": True,
            "user_no": "11111111",
            "user_name": "张三",
            "login_name": "zhangsan",
            "name_key": "张三",
        },
    )()
