"""Write the OpenAPI contract to api/openapi.json (or the path given as argv[1]).

Run from server/: `uv run python -m scripts.export_openapi`.

CI regenerates this file and fails on any diff, so the committed contract is
always what the server actually serves.
"""

import json
import sys
from pathlib import Path

from pydantic import SecretStr

from app.config import Settings
from app.main import create_app

DEFAULT_OUT = Path(__file__).resolve().parents[2] / "api" / "openapi.json"


def main() -> None:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_OUT
    # Placeholder settings: building the schema never touches the database.
    settings = Settings(
        database_url="postgresql+asyncpg://openapi@localhost/openapi",
        enroll_token=SecretStr("x" * 16),
        admin_token=SecretStr("x" * 16),
    )
    schema = create_app(settings).openapi()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(schema, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
    )
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
