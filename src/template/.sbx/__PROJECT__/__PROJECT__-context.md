# Sandbox notes for __PROJECT__

- You run in a Docker Sandbox (microVM). Network access is default-deny:
  only explicitly allowed hosts are reachable.
- If a network request is blocked, stop and tell me which host you need.
- Use `uv` for everything: `uv sync`, `uv add <pkg>`, `uv run pytest`.
