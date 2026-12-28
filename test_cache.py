import os,sys,tempfile,time,sqlite3
from unittest.mock import patch
sys.path.insert(0,"api-test-page")
import code_cache as c
import api_test_app as a
def payload(code,stamp):
 return {"code":0,"result":{"list":{"account":{"status":1,"result":code,"email_time":stamp}}}}
with tempfile.TemporaryDirectory() as d,patch.dict(os.environ,API_CODE_CACHE_DB=os.path.join(d,"test.db"),FOURK_APP_SECRET="secret",FOURK_APP_KEY="key",API_TEST_ACCESS_KEY="access"):
 now=time.time()
 with patch.object(c,"start_cleanup"):
  r,e=a.cached_selection(payload("0123",now-20),"verification","a@b.com","pw","netflix")
  assert r is None
  r,e=a.cached_selection(payload("012345",now-10),"signin","a@b.com","pw","netflix")
  assert r[0]["code"]=="0123" and r[0]["source"]=="database"
  r,e=a.cached_selection(payload("9999",now),"verification","a@b.com","pw","netflix")
  assert r[0]["code"]=="012345"
  r,e=a.cached_selection(payload("8888",now),"verification","a@b.com","different","netflix")
  assert r is None
  r,e=a.cached_selection({"code":0,"result":{"list":{"account":{"status":-1}}}},"signin","a@b.com","pw","netflix")
  assert r is None
  with patch.object(a,"query_provider",return_value=payload("123456",now)) as q:
   r=a.app.test_client().post("/api-test",data=dict(access_key="access",email="a@b.com",password="pw",platform="netflix",api_type="signin"))
   assert r.status_code==200 and b"9999" in r.data and q.call_count==1
 c.save("boundary","signin","0001",1000,1000)
 assert c.get("boundary","signin",1899)
 assert c.get("boundary","signin",1900) is None
 assert not c.save("boundary","signin","0001",1000,1900)
 c.save("newest","signin","1234",now,now)
 c.save("newest","signin","4321",now-10,now)
 assert c.get("newest","signin",now)["code"]=="1234"
 c.save("cleanup","signin","1111",now-899.8,now)
 c.start_cleanup()
 time.sleep(1.5)
 with c.connect() as db:
  assert db.execute("SELECT count(*) FROM codes WHERE account='cleanup'").fetchone()[0]==0
print("Passed API-first flow, both fallback directions, credential isolation, expiry, non-renewal, newer-code preservation and idle deletion.")
