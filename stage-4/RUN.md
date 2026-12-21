# Run Exposure Stage 4

From the `stage-4` directory, build the image and start the API.

```sh
docker build -t exposure:stage-4 .
docker run --name exposure-stage-4 -e PORT=8080 -p 8080:8080 exposure:stage-4
```

`GET /health` returns 200 when the database is ready. The API uses the supplied
`PORT`. Runtime dependencies are in the image and the API makes no outbound
requests.

The database and its write-ahead log live under `/data`. Restarting the same
container preserves both. To retain the state when replacing the container,
mount a Docker volume with `-v exposure-stage-4-data:/data`. Keep the database
and its write-ahead log on the same volume. Each mutation and its replay record
commit together before the service writes the HTTP response.

The planner checks dependency requirements across each deployment's simultaneous
upgrades and skips exposures with an active risk acceptance. Scans determine
installed versions. An amendment can change an exposure's due day through its
severity. A scan received up to 14 days late can revise earlier inventory and
exposure episodes.

`GET /summary`, `GET /exposures`, and deployment detail accept `as_of` for
end-of-day state. Summary and exposures also accept `known` alongside `as_of`
to read the state using only requests accepted by that knowledge cutoff.

Open `http://localhost:8080/dashboard` and enter the operations token to view
fleet risk and filter open exposures by ecosystem. The page and all assets are
served by the API container.

To migrate state, send the JSON from an earlier stage's `GET /_test/export` to
Stage 4's `POST /_test/import`. The import replaces the destination state and
preserves completed retry responses. Stage 3 exports retain their existing
historical reads. The imported service's highest accepted day becomes the
earliest day for new scans and for the `known` parameter.

Run the API checks against a disposable Stage 4 service with
`BASE_URL=http://localhost:8080 python3 tests/probe.py`. The probe resets state.
