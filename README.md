# logsentry

Reads SSH and web server logs, finds signs of attack and groups them into a short list of alerts.

**Level:** intermediate. **Needs:** Python 3.10 or later, with no other packages.

## Try it

```bash
python3 logsentry.py samples/auth.log samples/access.log --year 2026
```

Use it on your own logs:

```bash
sudo python3 logsentry.py /var/log/auth.log /var/log/nginx/access.log
python3 logsentry.py access.log.1.gz --json --min-severity medium
python3 logsentry.py auth.log --config config.example.json
```

## What it finds

| Alert | Severity | MITRE ATT&CK |
|---|---|---|
| SSH login after repeated failures | Critical | T1078 |
| SSH attempts against many users | High | T1110.003 |
| SSH password guessing | Medium | T1110.001 |
| Web login guessing | Medium | T1110 |
| SQL injection, traversal, XSS and similar attempts | Medium, or high if the server replied with success | T1190 |
| Many missing pages requested | Low | T1595.003 |

## Design notes

- **Sliding window:** failures count only if they happen close together, 10 minutes by default.
- **One alert per rule and address:** a long attack adds to one alert instead of printing thousands.
- **Double decoding:** catches paths such as `%252e%252e%252f`.
- **Untrusted input:** attackers control log text, so control characters are removed before printing.

Exit codes: `0` no alerts, `1` alerts, `2` error.

## Limits

- Pattern rules can miss attacks and can flag harmless requests.
- A success reply does not prove that an attack worked.
- If the server is behind a proxy, log the real client address first.
- Files are loaded into memory, so split very large logs.

## Test

```bash
python3 -m unittest -v
```

## License

MIT. See `LICENSE`.
