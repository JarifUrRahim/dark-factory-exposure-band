# Stage 1 service

Build from this directory with `docker build -t stage-1 .` and run with
`docker run --rm -p 8000:8000 -e PORT=8000 stage-1`. The health endpoint is
`GET /health`.
