import asyncio, sys, json, email
from email import policy
from aiosmtpd.controller import Controller
OUT = sys.argv[2]
class H:
    async def handle_DATA(self, server, session, env):
        m = email.message_from_bytes(env.content, policy=policy.default)
        open(OUT, "a").write(json.dumps({"to": env.rcpt_tos, "subject": m["Subject"], "text": m.get_body(("plain",)).get_content()}) + "\n")
        return "250 OK"
c = Controller(H(), hostname="127.0.0.1", port=int(sys.argv[1])); c.start()
print("sink up", flush=True); asyncio.get_event_loop().run_forever()
