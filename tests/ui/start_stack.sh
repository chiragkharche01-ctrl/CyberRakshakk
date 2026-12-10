#!/bin/bash
# starts SMTP sink (:2525) + CyberRakshak (:8765) against a fresh temp DB
pkill -f smtp_sink.py; pkill -f "uvicorn app:app"; sleep 0.5
rm -rf /tmp/ui && mkdir -p /tmp/ui && : > /tmp/ui/mail.jsonl
. /home/claude/venv/bin/activate
setsid python /home/claude/uitest/smtp_sink.py 2525 /tmp/ui/mail.jsonl > /tmp/ui/sink.log 2>&1 < /dev/null &
cd /home/claude/cyberrakshak
APP_ENV=test EMAIL_BACKEND=smtp SMTP_HOST=127.0.0.1 SMTP_PORT=2525 SMTP_SECURITY=none SECRET_KEY=ui-test-secret-$(head -c 24 /dev/urandom | base64 | tr -dc A-Za-z0-9) \
 DATABASE_PATH=/tmp/ui/ui.db REPORT_STORAGE_PATH=/tmp/ui/reports APP_BASE_URL=http://127.0.0.1:8765 PRIVACY_CONTACT_EMAIL=privacy@cyberrakshak.example \
 HOUSEKEEPING_ENABLED=0 setsid uvicorn app:app --host 127.0.0.1 --port 8765 --log-level warning > /tmp/ui/app.log 2>&1 < /dev/null &
for i in $(seq 1 40); do curl -s localhost:8765/api/health >/dev/null && break; sleep 0.25; done
curl -s localhost:8765/api/health; echo
