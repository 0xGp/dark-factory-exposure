# Exposure Stage 1

## Build

```sh
docker build -t exposure-stage1 .
```

## Run

```sh
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage1
```

The service listens on `0.0.0.0:$PORT` (default 8080).

## Endpoints

- `GET /health` -> `200` when ready
- `POST /_test/reset` -> reset state (no auth)
- `GET /_test/export` / `POST /_test/import` -> state transfer (no auth)
- API endpoints per spec require `Authorization: Bearer <token>`

## Persistence

State is persisted to `/data/state.json` (fsynced on each mutating request). The container filesystem keeps state across a process restart. To persist across container recreation, mount a volume at `/data`:

```sh
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage1
```

## Notes

- No external dependencies; Python stdlib only.
- No outbound network access required at runtime.
