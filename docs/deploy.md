# Deploying `t2-assets`

The box is `root@192.168.100.175`, the code lives in `/opt/t2`, and the service
is `t2-assets.service` on port 8002.

## Secrets are not part of the deploy target

`/etc/t2/t2.env` (mode 600, root:root) holds `T3_TOKEN`, `T9_TOKEN`,
`T6_TOKEN` and `T6_HMAC_KEY`. The systemd unit reads it through
`EnvironmentFile=`, so it survives every deployment. Names only are tracked in
`.env.example`.

## Deploy

```sh
rsync -az --delete --exclude .venv --exclude .git --exclude .pytest_cache \
      --exclude .env --exclude reports --exclude evidence \
      "/home/noobcachy/Documents/PCE/Final Project/repo-work/" \
      root@192.168.100.175:/opt/t2/

ssh root@192.168.100.175 \
  'cd /opt/t2 && .venv/bin/python -m pytest asset-discovery -q \
   && systemctl restart t2-assets && sleep 3 && systemctl is-active t2-assets'
```

`--exclude .env` keeps a stray local secret file out, and `--exclude reports`
/`--exclude evidence` keep the box's own run artefacts (`evidence/detect.log`,
`evidence/interop.log`, `reports/`) from being deleted by `--delete`.

## Verify

```sh
ssh root@192.168.100.175 '
  curl -s -o /dev/null -w "health:%{http_code}\n" http://127.0.0.1:8002/health
  TOK=$(grep "^T3_TOKEN=" /etc/t2/t2.env | cut -d= -f2)
  curl -s -o /dev/null -w "assets-no-token:%{http_code}\n" http://127.0.0.1:8002/api/v1/assets
  curl -s -o /dev/null -w "assets-with-token:%{http_code}\n" \
       -H "Authorization: Bearer $TOK" http://127.0.0.1:8002/api/v1/assets'
```

Expected: `health:200`, `assets-no-token:401`, `assets-with-token:200`.

## Tailscale subnet routes (required for the 10.10.x zones)

The Project CADT address plan (`10.10.10/20/30/40.0/24`) is reachable only
through the `t6-firewall` subnet router. Advertising is T6's job; **accepting is
ours**, and it is off by default. Without it the kernel has no route and traffic
silently exits via the LAN gateway:

```
# symptom
ip route get 10.10.20.10        -> via 192.168.100.1 dev eth0     (wrong)
ip route show table 52 | grep 10.10                              (empty)

# fix
tailscale set --accept-routes
sleep 3

# verified
ip route get 10.10.20.10        -> dev tailscale0 table 52 src 100.112.45.85
ip route show table 52          -> 10.10.10.0/24 ... 10.10.40.0/24 dev tailscale0
```

`--accept-routes` is not persisted in our deployment script and does survive
reboots (Tailscale stores it in prefs), but a rebuilt host needs it re-applied.
Record it in `docs/restore.md` step 6 if the restored VM must reach T6's zones.

Note for consumers: over Tailscale our packets carry source
`100.112.45.85`, **not** the logical `10.10.40.11`. Any peer firewall rule that
matches the logical source address will not fire until T6 either permits the
tailnet range or SNATs to the planned address.
