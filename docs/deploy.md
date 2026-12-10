# Deploying `t2-assets`

The box is `root@192.168.100.174`, the code lives in `/opt/t2`, and the service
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
      root@192.168.100.174:/opt/t2/

ssh root@192.168.100.174 \
  'cd /opt/t2 && .venv/bin/python -m pytest asset-discovery -q \
   && systemctl restart t2-assets && sleep 3 && systemctl is-active t2-assets'
```

`--exclude .env` keeps a stray local secret file out, and `--exclude reports`
/`--exclude evidence` keep the box's own run artefacts (`evidence/detect.log`,
`evidence/interop.log`, `reports/`) from being deleted by `--delete`.

## Verify

```sh
ssh root@192.168.100.174 '
  curl -s -o /dev/null -w "health:%{http_code}\n" http://127.0.0.1:8002/health
  TOK=$(grep "^T3_TOKEN=" /etc/t2/t2.env | cut -d= -f2)
  curl -s -o /dev/null -w "assets-no-token:%{http_code}\n" http://127.0.0.1:8002/api/v1/assets
  curl -s -o /dev/null -w "assets-with-token:%{http_code}\n" \
       -H "Authorization: Bearer $TOK" http://127.0.0.1:8002/api/v1/assets'
```

Expected: `health:200`, `assets-no-token:401`, `assets-with-token:200`.
