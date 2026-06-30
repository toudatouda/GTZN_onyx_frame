from __future__ import annotations

import base64
import hashlib
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import jwt
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import APIRouter
from fastapi import Depends
from fastapi import Form
from fastapi import Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
from pydantic import Field
from sqlalchemy.orm import Session

from onyx.configs.app_configs import OA_SSO_ADAPTER_ISSUER
from onyx.configs.app_configs import OA_SSO_BASE_URL
from onyx.configs.app_configs import OA_SSO_CALLBACK_URL
from onyx.configs.app_configs import OA_SSO_JWT_PRIVATE_KEY
from onyx.configs.app_configs import OA_SSO_OIDC_CLIENT_ID
from onyx.configs.app_configs import OA_SSO_OIDC_CLIENT_SECRET
from onyx.configs.app_configs import OA_SSO_PRIVATE_KEY
from onyx.configs.app_configs import OA_SSO_PUBLIC_KEY
from onyx.configs.app_configs import OA_SSO_SYSID
from onyx.configs.app_configs import REQUEST_TIMEOUT_SECONDS
from onyx.db.engine.sql_engine import get_session
from onyx.db.enums import PlatformUserBindStatus
from onyx.db.enums import SSOUserBindMethod
from onyx.db.models import OrgContactList
from onyx.db.models import SSOUserBinding
from onyx.db.oa_sso import create_sso_user_binding
from onyx.db.oa_sso import get_org_contacts_by_name
from onyx.db.oa_sso import get_sso_user_binding_by_user_no
from onyx.db.oa_sso import upsert_platform_user
from onyx.error_handling.error_codes import OnyxErrorCode
from onyx.error_handling.exceptions import OnyxError
from onyx.utils.logger import setup_logger

logger = setup_logger()

OA_SSO_AUTHORIZATION_PATH = "/sys/oa/authorize.do"
OA_SSO_USERINFO_PATH = "/sys/organization/servlet/AuthorizeServlet"
OIDC_KEY_ID = "oa-sso-adapter-key-1"
AUTH_CODE_TTL_SECONDS = 300
ACCESS_TOKEN_TTL_SECONDS = 3600


class OAUserInfo(BaseModel):
    user_no: str = Field(alias="userNo")
    user_name: str = Field(alias="userName")
    login_name: str = Field(alias="loginName")


class OASSOUserInfoResponse(BaseModel):
    success: bool
    message: str | None = None
    userinfo: OAUserInfo | None = None


class OASSOBindingResult(BaseModel):
    status: PlatformUserBindStatus
    user_no: str
    user_name: str
    login_name: str
    name_key: str | None = None
    contact_id: int | None = None
    bind_method: SSOUserBindMethod | None = None
    bind_note: str | None = None

    @property
    def is_bound(self) -> bool:
        return self.status == PlatformUserBindStatus.BOUND and self.name_key is not None


@dataclass(frozen=True)
class _AuthorizationCodeRecord:
    claims: dict[str, Any]
    expires_at: int


@dataclass(frozen=True)
class _AuthorizeStateRecord:
    client_id: str
    redirect_uri: str
    state: str
    expires_at: int


_AUTHORIZATION_CODES: dict[str, _AuthorizationCodeRecord] = {}
_AUTHORIZE_STATES: dict[str, _AuthorizeStateRecord] = {}
_SIGNING_KEY_CACHE: rsa.RSAPrivateKey | None = None


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return _b64url(raw)


def _require_config(value: str, name: str) -> str:
    if not value:
        raise OnyxError(OnyxErrorCode.ENV_VAR_GATED, f"{name} is not configured")
    return value


def _adapter_issuer(request: Request) -> str:
    if OA_SSO_ADAPTER_ISSUER:
        return OA_SSO_ADAPTER_ISSUER
    return str(request.url_for("oa_sso_jwks")).rsplit("/jwks", 1)[0]


def _oa_callback_url(request: Request, adapter_state: str) -> str:
    if OA_SSO_CALLBACK_URL:
        if "{adapter_state}" in OA_SSO_CALLBACK_URL:
            return OA_SSO_CALLBACK_URL.format(adapter_state=adapter_state)
        return f"{OA_SSO_CALLBACK_URL.rstrip('/')}/{adapter_state}"
    return str(request.url_for("oa_sso_callback", adapter_state=adapter_state))


def _load_signing_key() -> rsa.RSAPrivateKey:
    global _SIGNING_KEY_CACHE
    if _SIGNING_KEY_CACHE is not None:
        return _SIGNING_KEY_CACHE

    if OA_SSO_JWT_PRIVATE_KEY:
        key = serialization.load_pem_private_key(
            OA_SSO_JWT_PRIVATE_KEY.encode("utf-8"),
            password=None,
        )
        if not isinstance(key, rsa.RSAPrivateKey):
            raise OnyxError(OnyxErrorCode.INVALID_INPUT, "OA SSO JWT key must be RSA")
        _SIGNING_KEY_CACHE = key
        return key

    logger.warning("OA_SSO_JWT_PRIVATE_KEY is not configured; using ephemeral RSA key")
    _SIGNING_KEY_CACHE = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return _SIGNING_KEY_CACHE


def build_oa_sso_authorization_url(request: Request, adapter_state: str) -> str:
    base_url = _require_config(OA_SSO_BASE_URL, "OA_SSO_BASE_URL")
    callback_url = _oa_callback_url(request, adapter_state)
    return (
        f"{base_url}{OA_SSO_AUTHORIZATION_PATH}"
        f"?{urlencode({'method': 'ssoserve', 'sysid': OA_SSO_SYSID, 'callback': callback_url})}"
    )


def fetch_oa_userinfo(token: str) -> OAUserInfo:
    base_url = _require_config(OA_SSO_BASE_URL, "OA_SSO_BASE_URL")
    public_key = _require_config(OA_SSO_PUBLIC_KEY, "OA_SSO_PUBLIC_KEY")
    private_key = _require_config(OA_SSO_PRIVATE_KEY, "OA_SSO_PRIVATE_KEY")
    sign = hashlib.md5(  # noqa: S324 - required by OA SSO protocol
        f"{private_key}{public_key}{token}".encode("utf-8")
    ).hexdigest()

    try:
        response = requests.post(
            f"{base_url}{OA_SSO_USERINFO_PATH}",
            json={"key": public_key, "sign": sign, "token": token},
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        response.raise_for_status()
    except requests.RequestException as exc:
        raise OnyxError(OnyxErrorCode.BAD_GATEWAY, "OA SSO userinfo request failed") from exc

    payload = OASSOUserInfoResponse.model_validate(response.json())
    if not payload.success or payload.userinfo is None:
        raise OnyxError(OnyxErrorCode.UNAUTHENTICATED, "OA SSO token validation failed")
    return payload.userinfo


def bind_oa_userinfo(
    userinfo: OAUserInfo,
    db_session: Session,
) -> OASSOBindingResult:
    existing_binding = get_sso_user_binding_by_user_no(userinfo.user_no, db_session)
    if existing_binding is not None:
        if existing_binding.user_name != userinfo.user_name:
            logger.warning(
                "OA SSO userName changed for an existing user_no; preserving binding"
            )
        return _binding_to_result(existing_binding, userinfo.login_name)

    contacts = list(get_org_contacts_by_name(userinfo.user_name, db_session))
    if not contacts:
        upsert_platform_user(
            name_key=userinfo.user_name,
            display_name=userinfo.user_name,
            bind_status=PlatformUserBindStatus.MISSING_CONTACT,
            db_session=db_session,
        )
        db_session.commit()
        return OASSOBindingResult(
            status=PlatformUserBindStatus.MISSING_CONTACT,
            user_no=userinfo.user_no,
            user_name=userinfo.user_name,
            login_name=userinfo.login_name,
            name_key=userinfo.user_name,
        )

    bind_method = _auto_bind_method_for_contacts(contacts)
    if bind_method is None:
        upsert_platform_user(
            name_key=userinfo.user_name,
            display_name=userinfo.user_name,
            bind_status=PlatformUserBindStatus.PENDING_MANUAL,
            db_session=db_session,
        )
        db_session.commit()
        return OASSOBindingResult(
            status=PlatformUserBindStatus.PENDING_MANUAL,
            user_no=userinfo.user_no,
            user_name=userinfo.user_name,
            login_name=userinfo.login_name,
            name_key=userinfo.user_name,
        )

    primary_contact = contacts[0]
    upsert_platform_user(
        name_key=userinfo.user_name,
        display_name=userinfo.user_name,
        bind_status=PlatformUserBindStatus.BOUND,
        db_session=db_session,
    )
    binding = create_sso_user_binding(
        user_no=userinfo.user_no,
        name_key=userinfo.user_name,
        user_name=userinfo.user_name,
        contact_id=primary_contact.id,
        bind_method=bind_method,
        bind_note=None,
        db_session=db_session,
    )
    db_session.commit()
    return _binding_to_result(binding, userinfo.login_name)


def _binding_to_result(
    binding: SSOUserBinding,
    login_name: str,
) -> OASSOBindingResult:
    return OASSOBindingResult(
        status=PlatformUserBindStatus.BOUND,
        user_no=binding.user_no,
        user_name=binding.user_name,
        login_name=login_name,
        name_key=binding.name_key,
        contact_id=binding.contact_id,
        bind_method=binding.bind_method,
        bind_note=binding.bind_note,
    )


def _auto_bind_method_for_contacts(
    contacts: list[OrgContactList],
) -> SSOUserBindMethod | None:
    if len(contacts) == 1:
        return SSOUserBindMethod.AUTO_UNIQUE_NAME

    mobiles = {contact.mobile for contact in contacts}
    if len(mobiles) == 1:
        return SSOUserBindMethod.AUTO_SAME_MOBILE_MULTI_POSITION
    return None


def build_oidc_claims(
    binding: OASSOBindingResult,
    issuer: str,
    audience: str,
) -> dict[str, Any]:
    if not binding.is_bound:
        raise OnyxError(OnyxErrorCode.UNAUTHENTICATED, "OA SSO user is not bound")

    now = int(time.time())
    return {
        "iss": issuer,
        "sub": binding.user_no,
        "aud": audience,
        "iat": now,
        "exp": now + ACCESS_TOKEN_TTL_SECONDS,
        "email": f"{binding.user_no}@oa.local",
        "name": binding.name_key,
        "preferred_username": binding.login_name,
        "oa_user_no": binding.user_no,
        "oa_user_name": binding.user_name,
        "name_key": binding.name_key,
    }


def issue_authorization_code(claims: dict[str, Any]) -> str:
    code = _b64url(hashlib.sha256(f"{time.time_ns()}:{claims['sub']}".encode()).digest())
    _AUTHORIZATION_CODES[code] = _AuthorizationCodeRecord(
        claims=claims,
        expires_at=int(time.time()) + AUTH_CODE_TTL_SECONDS,
    )
    return code


def issue_authorize_state(
    *,
    client_id: str,
    redirect_uri: str,
    state: str,
) -> str:
    adapter_state = _b64url(
        hashlib.sha256(f"{time.time_ns()}:{client_id}:{redirect_uri}".encode()).digest()
    )
    _AUTHORIZE_STATES[adapter_state] = _AuthorizeStateRecord(
        client_id=client_id,
        redirect_uri=redirect_uri,
        state=state,
        expires_at=int(time.time()) + AUTH_CODE_TTL_SECONDS,
    )
    return adapter_state


def redeem_authorize_state(adapter_state: str) -> _AuthorizeStateRecord:
    record = _AUTHORIZE_STATES.pop(adapter_state, None)
    if record is None or record.expires_at < int(time.time()):
        raise OnyxError(OnyxErrorCode.INVALID_TOKEN, "Invalid or expired OA SSO state")
    return record


def redeem_authorization_code(code: str) -> dict[str, Any]:
    record = _AUTHORIZATION_CODES.pop(code, None)
    if record is None or record.expires_at < int(time.time()):
        raise OnyxError(OnyxErrorCode.INVALID_TOKEN, "Invalid or expired OA SSO code")
    return record.claims


def _client_credentials_from_basic_auth(auth_header: str) -> tuple[str, str] | None:
    if not auth_header.startswith("Basic "):
        return None
    try:
        decoded = base64.b64decode(auth_header.removeprefix("Basic ").strip()).decode(
            "utf-8"
        )
    except ValueError:
        return None
    client_id, separator, client_secret = decoded.partition(":")
    if not separator:
        return None
    return client_id, client_secret


def validate_oidc_client_credentials(
    *,
    request: Request,
    client_id: str,
    client_secret: str,
) -> None:
    basic_credentials = _client_credentials_from_basic_auth(
        request.headers.get("Authorization", "")
    )
    if basic_credentials is not None:
        client_id, client_secret = basic_credentials

    if client_id != OA_SSO_OIDC_CLIENT_ID:
        raise OnyxError(OnyxErrorCode.UNAUTHENTICATED, "Invalid OIDC client")
    if OA_SSO_OIDC_CLIENT_SECRET and client_secret != OA_SSO_OIDC_CLIENT_SECRET:
        raise OnyxError(OnyxErrorCode.UNAUTHENTICATED, "Invalid OIDC client")


def encode_id_token(claims: dict[str, Any]) -> str:
    private_key = _load_signing_key()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return jwt.encode(
        claims,
        private_pem,
        algorithm="RS256",
        headers={"kid": OIDC_KEY_ID},
    )


def build_jwks() -> dict[str, Any]:
    numbers = _load_signing_key().public_key().public_numbers()
    return {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": OIDC_KEY_ID,
                "n": _b64url_uint(numbers.n),
                "e": _b64url_uint(numbers.e),
            }
        ]
    }


router = APIRouter(prefix="/auth/oa-sso")


@router.get("/.well-known/openid-configuration")
def discovery(request: Request) -> dict[str, Any]:
    issuer = _adapter_issuer(request)
    return {
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}/authorize",
        "token_endpoint": f"{issuer}/token",
        "userinfo_endpoint": f"{issuer}/userinfo",
        "jwks_uri": f"{issuer}/jwks",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "profile", "email"],
        "token_endpoint_auth_methods_supported": [
            "client_secret_post",
            "client_secret_basic",
        ],
    }


@router.get("/jwks", name="oa_sso_jwks")
def jwks() -> dict[str, Any]:
    return build_jwks()


@router.get("/authorize")
def authorize(
    request: Request,
    redirect_uri: str,
    state: str = "",
    client_id: str = OA_SSO_OIDC_CLIENT_ID,
) -> RedirectResponse:
    if client_id != OA_SSO_OIDC_CLIENT_ID:
        raise OnyxError(OnyxErrorCode.UNAUTHENTICATED, "Invalid OIDC client")
    adapter_state = issue_authorize_state(
        client_id=client_id,
        redirect_uri=redirect_uri,
        state=state,
    )
    return RedirectResponse(
        build_oa_sso_authorization_url(request, adapter_state),
        status_code=302,
    )


@router.get("/callback/{adapter_state}", name="oa_sso_callback")
def oa_sso_callback(
    request: Request,
    token: str,
    adapter_state: str,
    db_session: Session = Depends(get_session),
) -> RedirectResponse:
    authorize_state = redeem_authorize_state(adapter_state)
    userinfo = fetch_oa_userinfo(token)
    binding = bind_oa_userinfo(userinfo, db_session)
    if not binding.is_bound:
        raise OnyxError(OnyxErrorCode.UNAUTHENTICATED, "OA SSO user is not bound")

    claims = build_oidc_claims(
        binding,
        _adapter_issuer(request),
        authorize_state.client_id,
    )
    code = issue_authorization_code(claims)

    separator = "&" if "?" in authorize_state.redirect_uri else "?"
    location = f"{authorize_state.redirect_uri}{separator}code={code}"
    if authorize_state.state:
        location += f"&state={authorize_state.state}"
    return RedirectResponse(location, status_code=302)


@router.post("/token")
def token(
    request: Request,
    grant_type: str = Form(...),
    code: str = Form(...),
    client_id: str = Form(OA_SSO_OIDC_CLIENT_ID),
    client_secret: str = Form(""),
) -> dict[str, Any]:
    if grant_type != "authorization_code":
        raise OnyxError(OnyxErrorCode.INVALID_INPUT, "Unsupported grant_type")
    validate_oidc_client_credentials(
        request=request,
        client_id=client_id,
        client_secret=client_secret,
    )

    claims = redeem_authorization_code(code)
    id_token = encode_id_token(claims)
    return {
        "access_token": id_token,
        "id_token": id_token,
        "token_type": "Bearer",
        "expires_in": ACCESS_TOKEN_TTL_SECONDS,
        "scope": "openid profile email",
    }


@router.get("/userinfo")
def userinfo(request: Request) -> dict[str, Any]:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise OnyxError(OnyxErrorCode.UNAUTHENTICATED, "Missing bearer token")
    token_value = auth_header.removeprefix("Bearer ").strip()
    try:
        return jwt.decode(
            token_value,
            _load_signing_key().public_key(),
            algorithms=["RS256"],
            options={"verify_aud": False},
        )
    except jwt.PyJWTError as exc:
        raise OnyxError(OnyxErrorCode.INVALID_TOKEN, "Invalid bearer token") from exc
