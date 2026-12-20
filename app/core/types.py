from typing import Any

# A JSON object from an outside source (OSV API records, request bodies we build).
# Values are Any because the schema is open and only partly known to us; code that
# reads a field checks its type at that point instead of trusting the shape.
JsonObject = dict[str, Any]
