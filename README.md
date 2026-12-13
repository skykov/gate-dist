# Gate mirror

Public releases for [Gate](https://github.com/skykov/gate) (source repository is private).

## Latest release

`https://github.com/skykov/gate-dist/releases/latest`

## Server probe feed

An hourly workflow measures the public VPN Gate list from a GitHub runner and
commits the result here, so the numbers are a plain file rather than an API:

| File | Use |
|---|---|
| `probe/latest.json` | most recent sample |
| `probe/history/<UTC stamp>.json` | one file per hour, a week kept |

Raw URL: `https://raw.githubusercontent.com/skykov/gate-dist/main/probe/latest.json`

Fields: `generated_at`, `vantage`, `gateway`, `probed`, `reachable`, `median_ms`,
and a `nodes` array of `{host, port, connect_ms, reachable, error, label}`.
Samples are TCP handshake times from the runner's region, not from your machine —
they say whether a node answers at all, not what your own path to it looks like.
