<<<<<<< HEAD
<<<<<<< HEAD
# QR Security Audit - Web Edition

## Starting the app (Windows)
1. Install Python 3.9+ (tick "Add python.exe to PATH").
2. Double-click one of these. On first run it installs the requirements and asks you to choose an admin password (saved privately in `secrets.bat`):
   - `Start_Local.bat` - admin page on this computer only.
   - `Start_For_Phones_On_WiFi.bat` - asks for this computer's IPv4 address (from `ipconfig`) so phones on the same Wi-Fi can open the join link.
   - `Start_With_Public_Link.bat` - for phones on mobile data: run `ngrok http 5000` first, then paste the https address it shows.

## Starting the app (macOS / Linux)
```
pip install -r requirements.txt
ADMIN_PASSWORD='your-password' python app.py
```

## Using it
- Admin page: `/admin` (login with ADMIN_PASSWORD, at least 8 characters). 5 wrong tries lock that IP out for 15 minutes.
- Participants: scan the QR on the admin page, or open the join link.
- The join link must be reachable from the phone, so use one of the Wi-Fi/public start files above. `127.0.0.1` only works on this computer.
- Set `REQUIRE_QR_TOKEN=1` if you want each join link to expire after one use (default is off).
- Participant ends their session by typing `terminate`; admin can also end sessions.

## Hosting online (Procfile / gunicorn)
Set these environment variables: `ADMIN_PASSWORD`, `SECRET_KEY`, `COOKIE_SECURE=1` (HTTPS), `TRUST_PROXY=1` (behind a proxy). `QR_URL` is optional - the QR uses the address you opened the admin page on. Keep a single worker (the Procfile does) because state is in memory.
=======
# my_college-
>>>>>>> 845e146c35b1e7d79f2f0febd626cb18944d0b09
=======
# my_college-
>>>>>>> ab947b81cc593824f8d8fcdbd717b857c70d57ea
