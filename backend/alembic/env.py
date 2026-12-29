from alembic import context
from sqlalchemy import create_engine

from app.config import get_settings
from app.models import Base


def include_object(obj, name, type_, reflected, compare_to):
    # Expression indexes cannot be compared reliably; migrations manage them explicitly.
    return not (type_ == "index" and name and name.endswith(("_fts", "_trgm")) and reflected)


if context.is_offline_mode():
    context.configure(url=get_settings().database_url, target_metadata=Base.metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    with create_engine(get_settings().database_url).connect() as connection:
        context.configure(connection=connection, target_metadata=Base.metadata, include_object=include_object)
        with context.begin_transaction():
            context.run_migrations()
