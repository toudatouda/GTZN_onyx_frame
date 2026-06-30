"""Add OA SSO name-key binding tables

Revision ID: d8b33f4d4f10
Revises: c7bf5721733e
Create Date: 2026-06-26 00:00:00.000000

"""

from alembic import op
import sqlalchemy as sa


revision = "d8b33f4d4f10"
down_revision = ("c7bf5721733e", "f3a9c1d4b7e2")
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS org_contact_list (
          id BIGSERIAL PRIMARY KEY,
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
    op.create_table(
        "platform_user",
        sa.Column("name_key", sa.Text(), nullable=False),
        sa.Column("display_name", sa.Text(), nullable=False),
        sa.Column(
            "bind_status",
            sa.Enum(
                "unbound",
                "bound",
                "pending_manual",
                "missing_contact",
                name="platformuserbindstatus",
                native_enum=False,
            ),
            server_default="unbound",
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("name_key"),
    )
    op.create_table(
        "sso_user_binding",
        sa.Column("user_no", sa.Text(), nullable=False),
        sa.Column("name_key", sa.Text(), nullable=False),
        sa.Column("user_name", sa.Text(), nullable=False),
        sa.Column("contact_id", sa.BigInteger(), nullable=True),
        sa.Column(
            "bind_method",
            sa.Enum(
                "auto_unique_name",
                "auto_same_mobile_multi_position",
                "manual",
                name="ssouserbindmethod",
                native_enum=False,
            ),
            nullable=False,
        ),
        sa.Column("bind_note", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["contact_id"], ["org_contact_list.id"]),
        sa.ForeignKeyConstraint(["name_key"], ["platform_user.name_key"]),
        sa.PrimaryKeyConstraint("user_no"),
        sa.UniqueConstraint("name_key"),
    )
    op.execute("CREATE INDEX IF NOT EXISTS idx_org_contact_name ON org_contact_list (name)")
    op.execute(
        "CREATE INDEX IF NOT EXISTS idx_sso_user_binding_name_key "
        "ON sso_user_binding (name_key)"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS idx_sso_user_binding_name_key")
    op.execute("DROP INDEX IF EXISTS idx_org_contact_name")
    op.drop_table("sso_user_binding")
    op.drop_table("platform_user")
    op.drop_table("org_contact_list")
