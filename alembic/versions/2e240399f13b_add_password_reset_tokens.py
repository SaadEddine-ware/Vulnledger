"""add_password_reset_tokens

Revision ID: 2e240399f13b
Revises: ac10a86adf45
Create Date: 2026-06-28 14:52:27.590441

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '2e240399f13b'
down_revision: Union[str, Sequence[str], None] = 'ac10a86adf45'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'password_reset_tokens',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('user_id', sa.Integer(), nullable=False, index=True),
        sa.Column('token', sa.String(128), unique=True, nullable=False, index=True),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
        sa.Column('used', sa.Integer(), default=0),
        sa.Column('created_at', sa.DateTime(), nullable=True),
    )


def downgrade() -> None:
    op.drop_table('password_reset_tokens')
