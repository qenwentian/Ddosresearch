# VPS deployment

This setup uses Nginx and two Gunicorn workers with four threads each. Nginx listens on `127.0.0.1:8080`. Gunicorn listens on `127.0.0.1:5000`.

The examples assume Ubuntu/Debian and install the project at `/opt/ddos-mvp` under a dedicated `ddoslab` account.

```bash
sudo apt update
sudo apt install -y nginx python3-venv
sudo useradd --system --create-home --shell /usr/sbin/nologin ddoslab
sudo mkdir -p /opt/ddos-mvp
sudo chown ddoslab:ddoslab /opt/ddos-mvp
```

Copy `server/`, `client/`, `scripts/`, `deploy/`, and `requirements.txt` into `/opt/ddos-mvp`. The server service writes its experiment logs to the `data/` directory there.

```bash
cd /opt/ddos-mvp
sudo -u ddoslab python3 -m venv .venv
sudo -u ddoslab .venv/bin/pip install --no-cache-dir -r requirements.txt
sudo install -d -o ddoslab -g ddoslab -m 0750 data
```

Install and start the included service and Nginx configuration:

```bash
sudo cp deploy/ddos-mvp.service /etc/systemd/system/ddos-mvp.service
sudo cp deploy/nginx.conf /etc/nginx/sites-available/ddos-mvp
sudo ln -sfn /etc/nginx/sites-available/ddos-mvp /etc/nginx/sites-enabled/ddos-mvp
sudo nginx -t
sudo systemctl daemon-reload
sudo systemctl enable nginx ddos-mvp
sudo systemctl restart ddos-mvp
sudo systemctl start nginx
sudo systemctl reload nginx
curl --fail --retry 5 --retry-connrefused http://127.0.0.1:8080/health
```

The systemd service initializes or migrates the request log once per start, before launching Gunicorn. Keep ports `8080` and `5000` closed to inbound Internet traffic. If you opened port `80` for this lab before, remove that rule if no other site uses it.

To open the website from your laptop, replace `USER@VPS_HOST` with your SSH login, run this command, and visit `http://127.0.0.1:8080/` in your browser.

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8080:127.0.0.1:8080 USER@VPS_HOST
```

Run experiments against the private listener. For a quick smoke test on the VPS:

```bash
python3 /opt/ddos-mvp/client/traffic_generator.py --target-port 8080 --mode legitimate --rate 5 --num-requests 50 --concurrency 5 --log-file "$PWD/smoke.csv"
```

For load runs, use the [legitimate probe workflow](../README.md#measuring-legitimate-user-availability) with `--target-port 8080` on both generators. Use separate writable log paths. Running the generator on the VPS shares CPU with the web server. An SSH tunnel also makes Nginx see the SSH server as the connection source, so this setup cannot measure source IP diversity.
