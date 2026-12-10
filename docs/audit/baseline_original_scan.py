import os, sys, logging
os.environ["DATABASE_PATH"]="/tmp/base2.db"; os.environ["REPORT_STORAGE_PATH"]="/tmp/base2_reports"
if os.path.exists("/tmp/base2.db"): os.remove("/tmp/base2.db")
sys.path.insert(0,"."); logging.disable(logging.CRITICAL)
import app as A
uid=A.ex("insert into users(email,password_hash,full_name,created_at) values('s@x.com','x','S',?)",(A.now(),))
for host in ["github.com","example.com"]:
    tid=A.ex("insert into targets(user_id,domain,created_at) values(?,?,?)",(uid,host,A.now()))
    sid=A.ex("insert into scans(target_id,user_id,status,authorization_confirmed,authorization_timestamp,created_at) values(?,?,'QUEUED',1,?,?)",(tid,uid,A.now(),A.now()))
    A.run_scan(sid,host)
    s=A.q("select status,overall_score,risk_level,total_checks,passed_checks,warning_checks,failed_checks,error_message from scans where id=?",(sid,),True)
    print(host,s)
    for c in A.q("select name,status,severity,substr(evidence,1,70) ev from checks where scan_id=?",(sid,))[:12]: print("   ",c)
