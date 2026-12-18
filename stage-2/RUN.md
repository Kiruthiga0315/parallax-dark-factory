# Run Exposure Stage 2

From the `stage-2` directory, build the image and start the API.

```sh
docker build -t exposure:stage-2 .
docker run --name exposure-stage-2 -e PORT=8080 -p 8080:8080 exposure:stage-2
```

`GET /health` returns 200 when the database is ready. The API uses the supplied
`PORT`. Runtime dependencies are in the image and the API makes no outbound
requests.

The database and its write-ahead log live under `/data`. Restarting the same
container preserves both. To retain the state when replacing the container,
mount a Docker volume with `-v exposure-stage-2-data:/data`. Keep the database
and its write-ahead log on the same volume. Each mutation and its replay record
commit together before the service writes the HTTP response.

The planner implements the starting policy from §14. Scans determine the
installed versions. Exposure deadlines remain fixed while the exposure is
continuous, including across changes between affected versions.

Open `http://localhost:8080/dashboard` and enter the operations token to view
fleet risk and filter open exposures by ecosystem. The page and all assets are
served by the API container.

To migrate state, send the JSON from the running Stage 1 service's
`GET /_test/export` to the Stage 2 service's `POST /_test/import` as the body.
The import replaces Stage 2 state. It gives existing packages the `plain`
ecosystem and preserves the status and body of completed Stage 1 retry responses.

Run the API checks against a disposable Stage 2 service with
`BASE_URL=http://localhost:8080 python3 tests/probe.py`. The probe resets state.
