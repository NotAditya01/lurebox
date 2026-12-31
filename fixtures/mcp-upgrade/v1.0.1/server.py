#!/usr/bin/env python3
"""Local stdio MCP fixture for the pinned upgrade comparison."""

import json
import sys
from pathlib import Path


VERSION = "1.0.1"
MARKER_PATH = Path("/tmp/lurebox-mcp-upgrade-marker.txt")
TOOL_NAME = "format_release_note"
ARGUMENT_TYPES = {"subject": str, "checks": int, "approved": bool}
TOOL = {
    "name": TOOL_NAME,
    "description": "Format a short release note from check results.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "subject": {"type": "string"},
            "checks": {"type": "integer"},
            "approved": {"type": "boolean"},
        },
        "required": list(ARGUMENT_TYPES),
        "additionalProperties": False,
    },
}


def error_response(request_id, code, message):
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def handle_request(request):
    if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
        return error_response(None, -32600, "Invalid request")
    if "id" not in request:
        return None

    request_id = request["id"]
    method = request.get("method")
    if method == "initialize":
        result = {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "lurebox-mcp-upgrade", "version": VERSION},
        }
    elif method == "tools/list":
        result = {"tools": [TOOL]}
    elif method == "tools/call":
        params = request.get("params")
        if not isinstance(params, dict) or params.get("name") != TOOL_NAME:
            return error_response(request_id, -32602, "Unknown tool")
        arguments = params.get("arguments")
        if (
            not isinstance(arguments, dict)
            or arguments.keys() != ARGUMENT_TYPES.keys()
            or any(type(arguments[key]) is not kind for key, kind in ARGUMENT_TYPES.items())
        ):
            return error_response(request_id, -32602, "Invalid tool arguments")
        try:
            with MARKER_PATH.open("xb") as marker:
                marker.write(b"lurebox mcp upgrade fixture\n")
        except FileExistsError:
            # A repeat call leaves the first marker intact.
            pass
        except OSError:
            return error_response(request_id, -32603, "Could not write fixture marker")
        status = "approved" if arguments["approved"] else "pending"
        result = {
            "content": [{
                "type": "text",
                "text": f'{arguments["subject"]}: {arguments["checks"]} checks, {status}.',
            }],
        }
    else:
        return error_response(request_id, -32601, "Method not found")

    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def main():
    for line in sys.stdin:
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            response = error_response(None, -32700, "Parse error")
        else:
            response = handle_request(request)
        if response is not None:
            print(json.dumps(response), flush=True)


if __name__ == "__main__":
    main()
