"""add_onboarding_done

Revision ID: ac10a86adf45
Revises: e4225c261626
Create Date: 2026-06-27 19:17:59.061447

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'ac10a86adf45'
down_revision: Union[str, Sequence[str], None] = 'e4225c261626'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('users', sa.Column('onboarding_done', sa.Integer(), nullable=True))


def downgrade() -> None:
    op.drop_column('users', 'onboarding_done')
