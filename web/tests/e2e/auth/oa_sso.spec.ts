import { test, expect, type APIRequestContext } from "@playwright/test";
import http from "http";
import type { AddressInfo } from "net";
import { spawn } from "child_process";
import path from "path";
import { fileURLToPath } from "url";
import { loginAs } from "@tests/e2e/utils/auth";
import { OnyxApiClient } from "@tests/e2e/utils/onyxApiClient";

const APP_BASE_URL = process.env.BASE_URL || "http://localhost:3000";
const REPO_ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../../.."
);
const BACKEND_DIR = path.join(REPO_ROOT, "backend");
const PYTHON_BIN = process.env.PYTHON_BIN || "python3";
const DOTENV_ENV_FILE =
  process.env.E2E_DOTENV_FILE || path.join(REPO_ROOT, ".vscode/.env");
const OA_SSO_TEST_TIMEOUT_MS = Number(
  process.env.OA_SSO_TEST_TIMEOUT_MS || "120000"
);
const OA_SSO_TEST_SERVER_PORT = Number(
  process.env.OA_SSO_TEST_SERVER_PORT || "19080"
);

type OaUserInfo = {
  userNo: string;
  userName: string;
  loginName: string;
};

type ContactFixture = {
  id: number;
  company_name: string;
  department_name: string;
  org_path: string;
  name: string;
  job_title: string;
  mobile: string | null;
  department_sort: number;
  person_sort: number;
};

type BindingRow = {
  user_no: string;
  name_key: string;
  user_name: string;
  bind_method: string;
  contact_id: number | null;
};

type PlatformUserRow = {
  name_key: string;
  display_name: string;
  bind_status: string;
};

type DbSnapshot = {
  binding: BindingRow | null;
  platform_user: PlatformUserRow | null;
  user_email_exists: boolean;
  oauth_account_count: number;
  access_token_count: number;
};

type CaseDefinition = {
  name: string;
  oaUser: OaUserInfo;
  contacts: ContactFixture[];
  expected: {
    loginSucceeds: boolean;
    bindStatus?: string;
    bindMethod?: string;
    retainedNameKey?: string;
  };
  existingBinding?: {
    name_key: string;
    user_name: string;
    contact_id: number | null;
    bind_method: string;
  };
};

type CaseRecord = CaseDefinition & {
  id: string;
};

class OaMockServer {
  private readonly tokenToUser = new Map<string, OaUserInfo>();
  private readonly pendingUsers: OaUserInfo[] = [];
  private server: http.Server;
  private _baseUrl: string | null = null;

  constructor() {
    this.server = http.createServer(async (req, res) => {
      try {
        await this.handle(req, res);
      } catch (error) {
        console.error("[oa-sso-mock] request failed", error);
        res.statusCode = 500;
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ success: false, message: "internal_error" }));
      }
    });
  }

  get baseUrl(): string {
    if (!this._baseUrl) {
      throw new Error("OA mock server has not started");
    }
    return this._baseUrl;
  }

  reset(): void {
    this.pendingUsers.length = 0;
    this.tokenToUser.clear();
  }

  enqueueUser(user: OaUserInfo): void {
    this.pendingUsers.push(user);
  }

  async start(): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      this.server.listen(OA_SSO_TEST_SERVER_PORT, "127.0.0.1", () => resolve());
      this.server.once("error", reject);
    });

    const address = this.server.address();
    if (!address || typeof address === "string") {
      throw new Error("Failed to resolve mock OA server address");
    }
    this._baseUrl = `http://127.0.0.1:${(address as AddressInfo).port}`;
  }

  async stop(): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      this.server.close((error) => {
        if (error) {
          reject(error);
          return;
        }
        resolve();
      });
    });
  }

  private async handle(
    req: http.IncomingMessage,
    res: http.ServerResponse
  ): Promise<void> {
    const requestUrl = new URL(req.url || "/", "http://127.0.0.1");

    if (
      req.method === "GET" &&
      requestUrl.pathname === "/sys/oa/authorize.do"
    ) {
      const callback = requestUrl.searchParams.get("callback");
      if (!callback) {
        res.statusCode = 400;
        res.end("missing callback");
        return;
      }

      const nextUser = this.pendingUsers.shift();
      if (!nextUser) {
        res.statusCode = 409;
        res.end("no pending OA user");
        return;
      }

      const token = `oa-token-${nextUser.userNo}-${Date.now()}`;
      this.tokenToUser.set(token, nextUser);
      const redirectUrl = new URL(callback);
      redirectUrl.searchParams.set("token", token);
      res.statusCode = 302;
      res.setHeader("location", redirectUrl.toString());
      res.end();
      return;
    }

    if (
      req.method === "POST" &&
      requestUrl.pathname === "/sys/organization/servlet/AuthorizeServlet"
    ) {
      const body = await readJsonBody(req);
      const token = typeof body.token === "string" ? body.token : null;
      const userinfo = token ? this.tokenToUser.get(token) : null;
      res.statusCode = 200;
      res.setHeader("content-type", "application/json");
      if (!userinfo) {
        res.end(
          JSON.stringify({
            success: false,
            message: "invalid_token",
          })
        );
        return;
      }

      res.end(
        JSON.stringify({
          success: true,
          userinfo,
        })
      );
      return;
    }

    res.statusCode = 404;
    res.end("not found");
  }
}

async function readJsonBody(
  req: http.IncomingMessage
): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const raw = Buffer.concat(chunks).toString("utf-8");
  return raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
}

async function runDbHelper<T>(
  payload: Record<string, unknown>
): Promise<T> {
  const inlineScript = `
import json
import os
import sys
from pathlib import Path

dotenv_path = Path(os.environ["OA_SSO_E2E_DOTENV_FILE"])
if dotenv_path.exists():
    for line in dotenv_path.read_text().splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key = key.strip()
        value = value.strip().strip("'").strip('"')
        os.environ.setdefault(key, value)

from onyx.db.engine.sql_engine import SqlEngine, get_session_with_tenant
from onyx.db.models import AccessToken, OAuthAccount, OrgContactList, PlatformUser, SSOUserBinding, User
from onyx.db.enums import PlatformUserBindStatus, SSOUserBindMethod
from shared_configs.configs import POSTGRES_DEFAULT_SCHEMA_STANDARD_VALUE

SqlEngine.init_engine(pool_size=1, max_overflow=0, app_name="oa_sso_playwright")

payload = json.loads(sys.stdin.read())
action = payload["action"]

with get_session_with_tenant(tenant_id=POSTGRES_DEFAULT_SCHEMA_STANDARD_VALUE) as session:
    if action == "prepare":
        user_no = payload["user_no"]
        user_name = payload["user_name"]
        email = payload["email"]
        name_keys = list(dict.fromkeys(payload["cleanup_name_keys"]))
        contact_ids = payload["contact_ids"]

        session.query(SSOUserBinding).filter(
            (SSOUserBinding.user_no == user_no)
            | (SSOUserBinding.name_key.in_(name_keys))
            | (SSOUserBinding.contact_id.in_(contact_ids))
        ).delete(synchronize_session=False)

        session.query(PlatformUser).filter(
            PlatformUser.name_key.in_(name_keys)
        ).delete(synchronize_session=False)

        session.query(OrgContactList).filter(
            OrgContactList.id.in_(contact_ids)
        ).delete(synchronize_session=False)

        user = session.query(User).filter(User.email == email).one_or_none()
        if user is not None:
            session.query(AccessToken).filter(
                AccessToken.user_id == user.id
            ).delete(synchronize_session=False)
            session.query(OAuthAccount).filter(
                OAuthAccount.user_id == user.id
            ).delete(synchronize_session=False)
            session.delete(user)

        for contact in payload["contacts"]:
            session.add(OrgContactList(**contact))

        existing_binding = payload.get("existing_binding")
        if existing_binding is not None:
            platform_user = PlatformUser(
                name_key=existing_binding["name_key"],
                display_name=existing_binding["name_key"],
                bind_status=PlatformUserBindStatus.BOUND,
            )
            session.merge(platform_user)
            session.flush()
            session.merge(
                SSOUserBinding(
                    user_no=user_no,
                    name_key=existing_binding["name_key"],
                    user_name=existing_binding["user_name"],
                    contact_id=existing_binding["contact_id"],
                    bind_method=SSOUserBindMethod(existing_binding["bind_method"]),
                    bind_note=None,
                )
            )

        session.commit()
        print(json.dumps({"ok": True}))

    elif action == "snapshot":
        user_no = payload["user_no"]
        email = payload["email"]
        binding = session.get(SSOUserBinding, user_no)
        platform_user = (
            session.get(PlatformUser, binding.name_key)
            if binding is not None
            else session.get(PlatformUser, payload["fallback_name_key"])
        )
        user = session.query(User).filter(User.email == email).one_or_none()
        snapshot = {
            "binding": None
            if binding is None
            else {
                "user_no": binding.user_no,
                "name_key": binding.name_key,
                "user_name": binding.user_name,
                "bind_method": binding.bind_method.value,
                "contact_id": binding.contact_id,
            },
            "platform_user": None
            if platform_user is None
            else {
                "name_key": platform_user.name_key,
                "display_name": platform_user.display_name,
                "bind_status": platform_user.bind_status.value,
            },
            "user_email_exists": user is not None,
            "oauth_account_count": 0
            if user is None
            else session.query(OAuthAccount).filter(OAuthAccount.user_id == user.id).count(),
            "access_token_count": 0
            if user is None
            else session.query(AccessToken).filter(AccessToken.user_id == user.id).count(),
        }
        print(json.dumps(snapshot))

    elif action == "cleanup":
        user_no = payload["user_no"]
        email = payload["email"]
        name_keys = list(dict.fromkeys(payload["cleanup_name_keys"]))
        contact_ids = payload["contact_ids"]

        session.query(SSOUserBinding).filter(
            (SSOUserBinding.user_no == user_no)
            | (SSOUserBinding.name_key.in_(name_keys))
            | (SSOUserBinding.contact_id.in_(contact_ids))
        ).delete(synchronize_session=False)

        session.query(PlatformUser).filter(
            PlatformUser.name_key.in_(name_keys)
        ).delete(synchronize_session=False)

        session.query(OrgContactList).filter(
            OrgContactList.id.in_(contact_ids)
        ).delete(synchronize_session=False)

        user = session.query(User).filter(User.email == email).one_or_none()
        if user is not None:
            session.query(AccessToken).filter(
                AccessToken.user_id == user.id
            ).delete(synchronize_session=False)
            session.query(OAuthAccount).filter(
                OAuthAccount.user_id == user.id
            ).delete(synchronize_session=False)
            session.delete(user)

        session.commit()
        print(json.dumps({"ok": True}))
    else:
        raise RuntimeError(f"unknown action: {action}")
`;

  return await new Promise<T>((resolve, reject) => {
    const proc = spawn(
      PYTHON_BIN,
      ["-c", inlineScript],
      {
        cwd: BACKEND_DIR,
        env: {
          ...process.env,
          OA_SSO_E2E_DOTENV_FILE: DOTENV_ENV_FILE,
          PYTHONPATH: BACKEND_DIR,
        },
        stdio: ["pipe", "pipe", "pipe"],
      }
    );

    let stdout = "";
    let stderr = "";
    proc.stdout.setEncoding("utf-8");
    proc.stderr.setEncoding("utf-8");
    proc.stdout.on("data", (chunk: string) => {
      stdout += chunk;
    });
    proc.stderr.on("data", (chunk: string) => {
      stderr += chunk;
    });
    proc.on("error", reject);
    proc.on("close", (code) => {
      if (stderr.trim()) {
        console.error("[oa-sso-db-helper:stderr]", stderr.trim());
      }
      if (code !== 0) {
        reject(
          new Error(`OA SSO DB helper failed with code ${code}: ${stderr || stdout}`)
        );
        return;
      }
      try {
        resolve(JSON.parse(stdout.trim()) as T);
      } catch (error) {
        reject(
          new Error(`Failed to parse OA SSO DB helper output: ${stdout}\n${String(error)}`)
        );
      }
    });
    proc.stdin.end(JSON.stringify(payload));
  });
}

function makeEmail(userNo: string): string {
  return `${userNo}@oa.local`;
}

function buildAuthStartUrl(): string {
  const authorizeUrl = new URL("/api/auth/oidc/authorize", APP_BASE_URL);
  authorizeUrl.searchParams.set("redirect", "true");
  authorizeUrl.searchParams.set("next", "/app");
  return authorizeUrl.toString();
}

async function verifyAuthedSession(
  pageRequest: APIRequestContext,
  expectedEmail: string
): Promise<void> {
  const response = await pageRequest.get("/api/me");
  expect(response.ok()).toBe(true);
  const body = (await response.json()) as { email: string };
  expect(body.email).toBe(expectedEmail);
}

async function verifyNoSession(
  pageRequest: APIRequestContext
): Promise<void> {
  const response = await pageRequest.get("/api/me");
  expect(response.ok()).toBe(false);
}

function cleanupNameKeys(testCase: CaseRecord): string[] {
  const keys = [testCase.oaUser.userName];
  if (testCase.existingBinding?.name_key) {
    keys.push(testCase.existingBinding.name_key);
  }
  return keys;
}

async function prepareFixtures(testCase: CaseRecord): Promise<void> {
  await runDbHelper(
    {
      action: "prepare",
      user_no: testCase.oaUser.userNo,
      user_name: testCase.oaUser.userName,
      email: makeEmail(testCase.oaUser.userNo),
      cleanup_name_keys: cleanupNameKeys(testCase),
      contact_ids: testCase.contacts.map((contact) => contact.id),
      contacts: testCase.contacts,
      existing_binding: testCase.existingBinding ?? null,
    }
  );
}

async function fetchSnapshot(testCase: CaseRecord): Promise<DbSnapshot> {
  return await runDbHelper<DbSnapshot>({
    action: "snapshot",
    user_no: testCase.oaUser.userNo,
    fallback_name_key: testCase.oaUser.userName,
    email: makeEmail(testCase.oaUser.userNo),
  });
}

async function cleanupFixtures(testCase: CaseRecord): Promise<void> {
  await runDbHelper(
    {
      action: "cleanup",
      user_no: testCase.oaUser.userNo,
      email: makeEmail(testCase.oaUser.userNo),
      cleanup_name_keys: cleanupNameKeys(testCase),
      contact_ids: testCase.contacts.map((contact) => contact.id),
    }
  );
}

async function bestEffortDeleteUser(
  adminClient: OnyxApiClient,
  email: string
): Promise<void> {
  const record = await adminClient.getUserByEmail(email);
  if (!record) {
    return;
  }
  try {
    await adminClient.deactivateUser(email);
  } catch (error) {
    console.warn(`[oa-sso] failed to deactivate ${email}`, error);
  }
  try {
    await adminClient.deleteUser(email);
  } catch (error) {
    console.warn(`[oa-sso] failed to delete ${email}`, error);
  }
}

function makeContact(
  base: Pick<ContactFixture, "id" | "name" | "mobile" | "department_sort" | "person_sort">,
  departmentName: string
): ContactFixture {
  return {
    id: base.id,
    company_name: "Onyx Test Org",
    department_name: departmentName,
    org_path: `Onyx Test Org/${departmentName}`,
    name: base.name,
    job_title: "Engineer",
    mobile: base.mobile,
    department_sort: base.department_sort,
    person_sort: base.person_sort,
  };
}

const cases: CaseDefinition[] = [
  {
    name: "oa sso logs in and auto-binds a unique directory user",
    oaUser: {
      userNo: "oae2e_unique_1001",
      userName: "OA E2E Unique",
      loginName: "oa_unique_login",
    },
    contacts: [
      makeContact(
        {
          id: 910001,
          name: "OA E2E Unique",
          mobile: "13800000001",
          department_sort: 1,
          person_sort: 1,
        },
        "Platform"
      ),
    ],
    expected: {
      loginSucceeds: true,
      bindStatus: "bound",
      bindMethod: "auto_unique_name",
    },
  },
  {
    name: "oa sso auto-binds same-name same-mobile multi-position contacts",
    oaUser: {
      userNo: "oae2e_multipos_1002",
      userName: "OA E2E Multi Position",
      loginName: "oa_multi_login",
    },
    contacts: [
      makeContact(
        {
          id: 910002,
          name: "OA E2E Multi Position",
          mobile: "13800000002",
          department_sort: 2,
          person_sort: 1,
        },
        "Search"
      ),
      makeContact(
        {
          id: 910003,
          name: "OA E2E Multi Position",
          mobile: "13800000002",
          department_sort: 3,
          person_sort: 1,
        },
        "Infra"
      ),
    ],
    expected: {
      loginSucceeds: true,
      bindStatus: "bound",
      bindMethod: "auto_same_mobile_multi_position",
    },
  },
  {
    name: "oa sso blocks same-name different-mobile contacts for manual binding",
    oaUser: {
      userNo: "oae2e_manual_1003",
      userName: "OA E2E Manual",
      loginName: "oa_manual_login",
    },
    contacts: [
      makeContact(
        {
          id: 910004,
          name: "OA E2E Manual",
          mobile: "13800000003",
          department_sort: 4,
          person_sort: 1,
        },
        "Marketing"
      ),
      makeContact(
        {
          id: 910005,
          name: "OA E2E Manual",
          mobile: "13800000004",
          department_sort: 5,
          person_sort: 1,
        },
        "Finance"
      ),
    ],
    expected: {
      loginSucceeds: false,
      bindStatus: "pending_manual",
    },
  },
  {
    name: "oa sso blocks missing directory contacts",
    oaUser: {
      userNo: "oae2e_missing_1004",
      userName: "OA E2E Missing",
      loginName: "oa_missing_login",
    },
    contacts: [],
    expected: {
      loginSucceeds: false,
      bindStatus: "missing_contact",
    },
  },
  {
    name: "oa sso keeps existing binding when OA userName changes",
    oaUser: {
      userNo: "oae2e_rename_1005",
      userName: "OA E2E Renamed",
      loginName: "oa_rename_login",
    },
    contacts: [
      makeContact(
        {
          id: 910006,
          name: "OA E2E Original",
          mobile: "13800000005",
          department_sort: 6,
          person_sort: 1,
        },
        "Ops"
      ),
    ],
    existingBinding: {
      name_key: "OA E2E Original",
      user_name: "OA E2E Original",
      contact_id: 910006,
      bind_method: "auto_unique_name",
    },
    expected: {
      loginSucceeds: true,
      bindStatus: "bound",
      bindMethod: "auto_unique_name",
      retainedNameKey: "OA E2E Original",
    },
  },
];

test.describe("OA SSO login flow", () => {
  test.describe.configure({ mode: "serial" });
  test.setTimeout(OA_SSO_TEST_TIMEOUT_MS);

  let oaServer: OaMockServer;

  test.beforeAll(async () => {
    oaServer = new OaMockServer();
    await oaServer.start();
  });

  test.afterAll(async () => {
    await oaServer.stop();
  });

  for (const definition of cases) {
    test(definition.name, async ({ page, browserName }) => {
      test.skip(
        browserName !== "chromium",
        "This spec currently targets the primary Chromium project only."
      );

      const authTypeResponse = await page.request.get("/api/auth/type");
      expect(authTypeResponse.ok()).toBe(true);
      const authType = (await authTypeResponse.json()) as {
        auth_type: string;
      };

      test.skip(
        authType.auth_type !== "oidc",
        `OA SSO E2E requires AUTH_TYPE=oidc, got ${authType.auth_type}`
      );

      const testCase: CaseRecord = {
        ...definition,
        id: definition.oaUser.userNo,
      };

      const adminClient = new OnyxApiClient(page.request);
      const userEmail = makeEmail(testCase.oaUser.userNo);

      await page.context().clearCookies();
      await loginAs(page, "admin");
      await bestEffortDeleteUser(adminClient, userEmail);
      oaServer.reset();
      await cleanupFixtures(testCase);
      await prepareFixtures(testCase);
      oaServer.enqueueUser(testCase.oaUser);

      try {
        await page.context().clearCookies();
        const mockAuthorizeRequest = page.waitForRequest(
          (request) =>
            request.url().startsWith(`${oaServer.baseUrl}/sys/oa/authorize.do`) &&
            request.method() === "GET"
        );
        await page.goto(buildAuthStartUrl());
        await mockAuthorizeRequest;
        await page.waitForLoadState("networkidle");

        if (testCase.expected.loginSucceeds) {
          await expect(page).toHaveURL(/\/app/, { timeout: 30000 });
          await verifyAuthedSession(page.request, userEmail);
        } else {
          await expect
            .poll(async () => page.url(), {
              timeout: 30000,
              message: "Expected login flow to stay out of /app",
            })
            .not.toContain("/app");
          await verifyNoSession(page.request);
        }

        const snapshot = await fetchSnapshot(testCase);
        if (testCase.expected.loginSucceeds) {
          expect(snapshot.user_email_exists).toBe(true);
          expect(snapshot.oauth_account_count).toBeGreaterThan(0);
          expect(snapshot.access_token_count).toBeGreaterThan(0);
          expect(snapshot.binding).not.toBeNull();
          expect(snapshot.platform_user?.bind_status).toBe(
            testCase.expected.bindStatus
          );
          expect(snapshot.binding?.bind_method).toBe(
            testCase.expected.bindMethod
          );
          expect(snapshot.binding?.name_key).toBe(
            testCase.expected.retainedNameKey ?? testCase.oaUser.userName
          );
          expect(snapshot.binding?.user_name).toBe(
            testCase.expected.retainedNameKey ?? testCase.oaUser.userName
          );
        } else {
          expect(snapshot.user_email_exists).toBe(false);
          expect(snapshot.oauth_account_count).toBe(0);
          expect(snapshot.access_token_count).toBe(0);
          expect(snapshot.binding).toBeNull();
          expect(snapshot.platform_user?.bind_status).toBe(
            testCase.expected.bindStatus
          );
        }
      } finally {
        await loginAs(page, "admin");
        await bestEffortDeleteUser(adminClient, userEmail);
        await cleanupFixtures(testCase);
        oaServer.reset();
        await page.context().clearCookies();
      }
    });
  }
});
