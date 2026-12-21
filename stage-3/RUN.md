# Run Exposure Stage 3

From the `stage-3` directory, build the image and start the API.

```sh
docker build -t exposure:stage-3 .
docker run --name exposure-stage-3 -e PORT=8080 -p 8080:8080 exposure:stage-3
```

`GET /health` returns 200 when the database is ready. The API uses the supplied
`PORT`. Runtime dependencies are in the image and the API makes no outbound
requests.

The database and its write-ahead log live under `/data`. Restarting the same
container preserves both. To retain the state when replacing the container,
mount a Docker volume with `-v exposure-stage-3-data:/data`. Keep the database
and its write-ahead log on the same volume. Each mutation and its replay record
commit together before the service writes the HTTP response.

The planner implements the starting policy from §14 and checks dependency
requirements after all planned upgrades on a deployment. Scans determine the
installed versions. Exposure deadlines remain fixed while the exposure is continuous.
`GET /summary`, `GET /exposures`, and deployment detail accept `as_of` to read
end-of-day state.

Open `http://localhost:8080/dashboard` and enter the operations token to view
fleet risk and filter open exposures by ecosystem. The page and all assets are
served by the API container.

To migrate state, send the JSON from the Stage 1 or Stage 2 service's
`GET /_test/export` to Stage 3's `POST /_test/import` as the body. The import
replaces the destination state, preserves completed retry responses, and starts
historical reads at the imported service's highest accepted day. Stage 1
packages use `plain`. Stage 2 packages keep their ecosystem.

Run the API checks against a disposable Stage 3 service with
`BASE_URL=http://localhost:8080 python3 tests/probe.py`. The probe resets state.
