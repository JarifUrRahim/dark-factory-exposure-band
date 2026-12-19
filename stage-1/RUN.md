# Exposure API

Run with `PORT=8000 python3 app.py`. The service uses only Python's standard library.

Exposure and fleet-summary routes require `Authorization: Bearer <token>`. The default token is `test-token`; set `API_TOKEN` to override it. Optional `EXPOSURES_JSON` can provide a JSON array of exposure objects.
