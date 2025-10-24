# Virtual Environment

To run the MCP server directly with `uv` you need to do the following:

1. Create uv virtual environment:

```
jizquierdo@jizquierdo-mbp:linux-mcp-server $ uv venv
Using CPython 3.13.3 interpreter at: /opt/homebrew/opt/python@3.13/bin/python3.13
Creating virtual environment at: .venv
Activate with: source .venv/bin/activate
```

2. Activate virtual environment with: `source .venv/bin/activate`

```
jizquierdo@jizquierdo-mbp:linux-mcp-server $ source .venv/bin/activate
```

3. Install all requirements (e.g. `requirements.txt` file)

```
(linux-mcp-server) jizquierdo@jizquierdo-mbp:linux-mcp-server $ uv pip install -r requirements.txt
Resolved 34 packages in 901ms
Prepared 5 packages in 631ms
Installed 34 packages in 22ms
 + annotated-types==0.7.0
 + anyio==4.10.0
 + asyncio==4.0.0
 + attrs==25.3.0
 + bcrypt==4.3.0
 + certifi==2025.8.3
 + cffi==1.17.1
 + click==8.2.1
 + cryptography==45.0.7
 + h11==0.16.0
 + httpcore==1.0.9
 + httpx==0.28.1
 + httpx-sse==0.4.1
 + idna==3.10
 + invoke==2.2.0
 + jsonschema==4.25.1
 + jsonschema-specifications==2025.4.1
 + mcp==1.13.1
 + paramiko==4.0.0
 + pycparser==2.22
 + pydantic==2.11.7
 + pydantic-core==2.33.2
 + pydantic-settings==2.10.1
 + pynacl==1.5.0
 + python-dotenv==1.1.1
 + python-multipart==0.0.20
 + referencing==0.36.2
 + rpds-py==0.27.1
 + sniffio==1.3.1
 + sse-starlette==3.0.2
 + starlette==0.47.3
 + typing-extensions==4.15.0
 + typing-inspection==0.4.1
 + uvicorn==0.35.0

```

4. List all packages to check if everything is installed correctly:

```
(linux-mcp-server) jizquierdo@jizquierdo-mbp:linux-mcp-server $ uv pip list
Package                   Version
------------------------- --------
annotated-types           0.7.0
anyio                     4.10.0
asyncio                   4.0.0
attrs                     25.3.0
bcrypt                    4.3.0
certifi                   2025.8.3
cffi                      1.17.1
click                     8.2.1
cryptography              45.0.7
h11                       0.16.0
httpcore                  1.0.9
httpx                     0.28.1
httpx-sse                 0.4.1
idna                      3.10
invoke                    2.2.0
jsonschema                4.25.1
jsonschema-specifications 2025.4.1
mcp                       1.13.1
paramiko                  4.0.0
pycparser                 2.22
pydantic                  2.11.7
pydantic-core             2.33.2
pydantic-settings         2.10.1
pynacl                    1.5.0
python-dotenv             1.1.1
python-multipart          0.0.20
referencing               0.36.2
rpds-py                   0.27.1
sniffio                   1.3.1
sse-starlette             3.0.2
starlette                 0.47.3
typing-extensions         4.15.0
typing-inspection         0.4.1
uvicorn                   0.35.0
```

5. Check python interpreter

```
(linux-mcp-server) jizquierdo@jizquierdo-mbp:linux-mcp-server $ which python
/Users/jizquierdo/Documents/Juniper/Projects/heydolon/linux-mcp-server/.venv/bin/python
(linux-mcp-server) jizquierdo@jizquierdo-mbp:linux-mcp-server $
```

6. Configure Claude to make use of your Linux MCP server with the following configuration file:

```json
{
  "mcpServers": {
    "mcp-linux": {
      "type": "stdio",
      "command": "/Users/jizquierdo/.local/bin/uv",
      "args": [ "run", 
                "/Users/jizquierdo/Documents/Juniper/Projects/heydolon/linux-mcp-server/.venv/bin/python", 
                "/Users/jizquierdo/Documents/Juniper/Projects/heydolon/linux-mcp-server/linux-mcp-server.py"],
      "cwd": "/Users/jizquierdo/Documents/Juniper/Projects/heydolon/linux-mcp-server"
    }
  },
  "globalShortcut": ""
}
```
