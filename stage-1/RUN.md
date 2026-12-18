# Run Exposure Stage 1

From the `stage-1` directory, build the image and start the API.

```sh
docker build -t exposure:stage-1 .
docker run --name exposure-stage-1 -e PORT=8080 -p 8080:8080 exposure:stage-1
```

`GET /health` returns 200 when the database is ready. The API uses the supplied
`PORT`. Runtime dependencies are in the image and the API makes no outbound
requests.

The database and its write-ahead log live under `/data`. Restarting the same
container preserves both. To retain the state when replacing the container,
mount a Docker volume with `-v exposure-stage-1-data:/data`. Keep the database
and its write-ahead log on the same volume. Each mutation and its replay record
commit together before the service writes the HTTP response.

The planner implements the starting policy from §14. Scans determine the
installed versions. Exposure deadlines remain fixed while the exposure is
continuous, including across changes between affected versions.
