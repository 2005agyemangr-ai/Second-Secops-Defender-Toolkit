# Wi-Fi Security Audit Dashboard

A framework-free static dashboard for reviewing authorized Wi-Fi survey exports. It does not capture packets, crack credentials, test passwords, deauthenticate devices, or connect to access points.

## Run locally
```bash
python3 -m http.server 8080 --directory 06-wifi-security-audit
```
Open `http://localhost:8080`.

## Input formats
- JSON: an array or an object with `networks` or `access_points`
- CSV: `ssid,bssid,security,band,signal`

The parser accepts common field aliases such as `name`, `mac`, `encryption`, `protocol`, and `frequency`.

## Safety
Only import data from networks you own or have explicit written authorization to assess. Findings are a dashboarding aid, not a guarantee of security posture.

## GitHub Pages
1. Open repository **Settings > Pages**.
2. Set **Source** to **GitHub Actions**.
3. Open the repository's Actions page and run **Deploy Wi-Fi security dashboard** manually.
4. The public URL will be shown in the deployment environment.
