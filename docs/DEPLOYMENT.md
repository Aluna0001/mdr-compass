# Deployment

Production is one Linux VM running `docker-compose.prod.yml`. Nothing is specific
to a hosting provider; the steps below use Hetzner Cloud.

```
Browser -> Cloudflare -> Caddy (80/443) -+-> /          frontend (nginx) -> /api -> backend -> db
                                         +-> /grafana/  grafana -> prometheus -> backend
```

Only Caddy publishes ports. Every push to `main` builds the images and deploys them.

## 1. Create the server

In the Hetzner Cloud Console:

- Image: Ubuntu 24.04. Type: **x86** with at least 2 GB RAM (e.g. CPX12). Not an
  Arm (CAX) type: the workflow builds x86 images only. The memory limits in
  `docker-compose.prod.yml` are sized for 2 GB RAM plus 2 GB swap.
- Add your SSH key, and enable Backups.
- Attach a Hetzner Cloud Firewall allowing inbound TCP 22, 80 and 443 only. Port 22
  must be open to GitHub's runners. (Use this rather than `ufw`, which Docker's
  published ports bypass.)

Then, as root on the server:

```bash
# 2 GB swap (skip if `swapon --show` already lists one)
fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
echo '/swapfile none swap sw 0 0' >> /etc/fstab

# Log rotation: Docker's logs have no size limit by default
mkdir -p /etc/docker
cat > /etc/docker/daemon.json <<'EOF'
{
  "log-driver": "json-file",
  "log-opts": { "max-size": "10m", "max-file": "3" }
}
EOF

curl -fsSL https://get.docker.com | sh
adduser --disabled-password --gecos "" deploy
usermod -aG docker deploy
install -d -m 700 -o deploy -g deploy /home/deploy/.ssh
install -d -o deploy -g deploy /home/deploy/mdr-compass
```

## 2. Create a deploy key

On your own machine, make a key used only by GitHub Actions:

```bash
ssh-keygen -t ed25519 -N "" -f ~/.ssh/mdr-compass-deploy
ssh root@SERVER_IP 'cat > /home/deploy/.ssh/authorized_keys && chown deploy:deploy /home/deploy/.ssh/authorized_keys && chmod 600 /home/deploy/.ssh/authorized_keys' < ~/.ssh/mdr-compass-deploy.pub
```

Update the repository secrets (Settings > Secrets and variables > Actions):

| Secret | Value |
| --- | --- |
| `SERVER_IP` | the new server's IPv4 address |
| `SERVER_USER` | `deploy` |
| `SERVER_SSH_KEY` | contents of `~/.ssh/mdr-compass-deploy` (the private key) |

## 3. Create `.env` on the server

Copy `.env.example` to `/home/deploy/mdr-compass/.env`, fill it in and restrict it:

```bash
scp -i ~/.ssh/mdr-compass-deploy .env.example deploy@SERVER_IP:mdr-compass/.env
ssh -i ~/.ssh/mdr-compass-deploy deploy@SERVER_IP
chmod 600 ~/mdr-compass/.env
nano ~/mdr-compass/.env
```

Use new passwords (`openssl rand -hex 24`). Avoid `$` in values: Compose expands it.

## 4. Point the domain at the server

In Cloudflare DNS, set the `A` records for `mdr-compass.dk` and `www` to the new IP.
Remove any `AAAA` records unless the server's IPv6 is in use.

1. Set both records to **DNS only** (grey cloud) for the first deploy, so Caddy can
   get its certificates.
2. Once https://mdr-compass.dk works, set SSL/TLS mode to **Full (strict)**, then
   turn the proxy (orange cloud) back on. "Flexible" would cause a redirect loop.

## 5. Deploy

Push to `main`, or re-run the latest Deploy workflow. Then check on the server:

```bash
cd ~/mdr-compass
docker compose -f docker-compose.prod.yml ps
docker compose -f docker-compose.prod.yml logs caddy backend
```

## 6. Import existing alerts

This **replaces** the server's database, so do it once, before adding alerts there.
Copy the dump over from your machine:

```bash
scp -i ~/.ssh/mdr-compass-deploy ~/mdr-compass-alerts.sql deploy@SERVER_IP:mdr-compass/
```

Then on the server:

```bash
cd ~/mdr-compass
alias dc='docker compose -f docker-compose.prod.yml'
dc stop backend
dc exec db sh -c 'dropdb -U "$POSTGRES_USER" "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" "$POSTGRES_DB"'
dc exec -T db sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < mdr-compass-alerts.sql
dc start backend
```

## Monitoring

Grafana is at https://mdr-compass.dk/grafana/ (log in with `GRAFANA_USER` /
`GRAFANA_PASSWORD`). The Prometheus data source and the MDR Compass dashboard are
provisioned from `deploy/grafana/` and `grafana-dashboard.json`, so a new server needs
no manual setup. To change the dashboard permanently, export it from Grafana and
commit it to `grafana-dashboard.json`.

Prometheus keeps 30 days of data and has no public port. To open it:

```bash
ssh deploy@SERVER_IP 'docker inspect -f "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}" mdr-compass-prometheus-1'
ssh -L 9090:PROMETHEUS_CONTAINER_IP:9090 deploy@SERVER_IP   # then http://localhost:9090
```

## Database backup

```bash
docker compose -f docker-compose.prod.yml exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"' | gzip > "backup-$(date +%F).sql.gz"
```
