
from sqlalchemy import inspect

from app.database import engine


TABLE_NAME = "password_reset_tokens"

new_columns = {
    "attempt_count": (
        "INTEGER NOT NULL DEFAULT 0"
    ),
    "reset_token_hash": (
        "VARCHAR(64)"
    ),
    "reset_token_expires_at": (
        "DATETIME"
    ),
    "reset_token_used": (
        "BOOLEAN NOT NULL DEFAULT 0"
    )
}

# Get existing database columns
inspector = inspect(engine)

existing_columns = {
    column["name"]
    for column in inspector.get_columns(TABLE_NAME)
}

# Add only missing columns
with engine.begin() as connection:

    for column_name, column_definition in new_columns.items():

        if column_name not in existing_columns:

            connection.exec_driver_sql(
                f"ALTER TABLE {TABLE_NAME} "
                f"ADD COLUMN {column_name} "
                f"{column_definition}"
            )

            print(f"{column_name} added successfully!")

        else:
            print(f"{column_name} already exists. Skipping.")

print("\nDatabase migration completed!")
