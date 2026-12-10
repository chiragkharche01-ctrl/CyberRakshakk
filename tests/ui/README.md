Browser end-to-end tests (headless Chromium via puppeteer-core + @sparticuz/chromium; runs in a sandbox without a system browser).
    npm install && ./start_stack.sh      # app on :8765 + SMTP capture sink on :2525, fresh temp DB (edit paths inside for your machine)
    node ui.mjs                          # 38 tests: signup->onboarding->scan (real github.com scan)->reset->responsive->delete account
    # ui_verify.mjs needs an unverified account: insert one with security.hash_password() (see AUDIT_REPORT), then: node ui_verify.mjs
Requires network access for the real-scan step. Chromium is launched with --no-proxy-server so localhost bypasses any sandbox proxy.
