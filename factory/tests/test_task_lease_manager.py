import hashlib
import os
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timezone, timedelta
from factory.scripts.task_lease_manager import (
    LeaseError, acquire_lease, initialize_store, renew_lease, transition_lease
)

NOW=datetime(2026,12,12,12,0,tzinfo=timezone.utc)
TASK="12345678-1234-4234-8234-123456789abc"
WORKER="worker-lease-01"
FP="a"*64
COMMIT="b"*40
POLICY="c"*64
ENVELOPE="d"*64

def fixture(task=TASK, key="lease-idempotency-key-0001"):
    request={
      "schema_version":1,"task_id":task,"worker_id":WORKER,"worker_fingerprint_sha256":FP,
      "source_commit":COMMIT,"target":"android/current_stable","task_envelope_sha256":ENVELOPE,
      "authorization_policy_sha256":POLICY,"resource_keys":["android-sdk:stable","device:emulator-01"],
      "required_capabilities":["android-build","device-test"],"available_slots":2,"max_concurrent_leases":2,
      "ttl_seconds":120,"idempotency_key":key
    }
    auth={"authenticated":True,"signature_verified":True,"nonce_consumed":True,
          "worker_id":WORKER,"principal_id":WORKER,"message_type":"LEASE_ACCEPT"}
    rbac={"decision":"ALLOW","action":"ACCEPT_LEASE","resource":"tasks/"+task,"policy_sha256":POLICY}
    worker={"worker_id":WORKER,"trust_state":"READY_FOR_TASK","subject_key_sha256":FP,
            "capabilities":["android-build","device-test"],"max_concurrent_leases":2}
    return request,auth,rbac,worker

class TaskLeaseTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:",isolation_level=None)
        initialize_store(self.db)
        self.request,self.auth,self.rbac,self.worker=fixture()

    def tearDown(self):
        self.db.close()

    def acquire(self, **changes):
        req=dict(self.request); req.update(changes)
        return acquire_lease(self.db,req,self.auth,self.rbac,self.worker,now=NOW)

    def test_acquire_creates_active_lease_and_fencing_token(self):
        result=self.acquire()
        self.assertEqual(result["state"],"ACTIVE")
        self.assertGreaterEqual(result["fencing_token"],1)
        self.assertFalse(result["task_dispatched"])

    def test_idempotent_retry_returns_same_lease(self):
        first=self.acquire()
        second=self.acquire()
        self.assertEqual(first["lease_id"],second["lease_id"])

    def test_idempotency_key_cannot_be_reused_for_other_request(self):
        self.acquire()
        with self.assertRaisesRegex(LeaseError,"different request"):
            self.acquire(ttl_seconds=180)

    def test_only_one_live_lease_per_task(self):
        self.acquire()
        other,auth,rbac,worker=fixture(key="lease-idempotency-key-0002")
        other["resource_keys"]=["different:exclusive-resource"]
        with self.assertRaises(sqlite3.IntegrityError):
            acquire_lease(self.db,other,auth,rbac,worker,now=NOW)

    def test_resource_lock_blocks_conflicting_lease(self):
        self.acquire()
        other,auth,rbac,worker=fixture(task="22345678-1234-4234-8234-123456789abc",
                                       key="lease-idempotency-key-0002")
        with self.assertRaisesRegex(LeaseError,"resource conflict"):
            acquire_lease(self.db,other,auth,rbac,worker,now=NOW)

    def test_missing_authentication_blocks(self):
        auth=dict(self.auth); auth["signature_verified"]=False
        with self.assertRaisesRegex(LeaseError,"verified"):
            acquire_lease(self.db,self.request,auth,self.rbac,self.worker,now=NOW)

    def test_rbac_must_be_task_bound(self):
        rbac=dict(self.rbac); rbac["resource"]="tasks/other"
        with self.assertRaisesRegex(LeaseError,"not bound"):
            acquire_lease(self.db,self.request,self.auth,rbac,self.worker,now=NOW)

    def test_non_ready_worker_is_blocked(self):
        worker=dict(self.worker); worker["trust_state"]="QUARANTINED"
        with self.assertRaisesRegex(LeaseError,"READY_FOR_TASK"):
            acquire_lease(self.db,self.request,self.auth,self.rbac,worker,now=NOW)

    def test_missing_capability_is_blocked(self):
        worker=dict(self.worker); worker["capabilities"]=["android-build"]
        with self.assertRaisesRegex(LeaseError,"lacks"):
            acquire_lease(self.db,self.request,self.auth,self.rbac,worker,now=NOW)

    def test_worker_concurrency_limit_is_trusted_and_enforced(self):
        self.acquire()
        other,auth,rbac,worker=fixture(task="62345678-1234-4234-8234-123456789abc",
                                       key="lease-idempotency-key-0006")
        worker["max_concurrent_leases"]=1
        other["max_concurrent_leases"]=1
        other["available_slots"]=1
        other["resource_keys"]=["different:exclusive-resource"]
        with self.assertRaisesRegex(LeaseError,"concurrency limit reached"):
            acquire_lease(self.db,other,auth,rbac,worker,now=NOW)

    def test_no_capacity_is_blocked(self):
        with self.assertRaisesRegex(LeaseError,"no available capacity"):
            self.acquire(available_slots=0)

    def test_renewal_requires_current_fencing_token(self):
        result=self.acquire()
        with self.assertRaisesRegex(LeaseError,"fenced"):
            renew_lease(self.db,result["lease_id"],WORKER,result["fencing_token"]+1,180,now=NOW)

    def test_valid_renewal_extends_expiry(self):
        result=self.acquire()
        renewed=renew_lease(self.db,result["lease_id"],WORKER,result["fencing_token"],180,now=NOW+timedelta(seconds=30))
        self.assertGreater(renewed["expires_at"],result["expires_at"])

    def test_renewal_cannot_shorten_existing_expiry(self):
        result=self.acquire()
        with self.assertRaisesRegex(LeaseError,"must extend"):
            renew_lease(self.db,result["lease_id"],WORKER,result["fencing_token"],30,now=NOW)
        
    def test_expired_lease_releases_resources_and_cannot_renew(self):
        result=self.acquire()
        with self.assertRaisesRegex(LeaseError,"inactive, expired"):
            renew_lease(self.db,result["lease_id"],WORKER,result["fencing_token"],180,now=NOW+timedelta(seconds=121))
        state=self.db.execute("SELECT state FROM task_leases WHERE lease_id=?",(result["lease_id"],)).fetchone()[0]
        self.assertEqual(state,"EXPIRED")
        lock_count=self.db.execute("SELECT COUNT(*) FROM lease_resource_locks WHERE lease_id=?",(result["lease_id"],)).fetchone()[0]
        self.assertEqual(lock_count,0)
        other,auth,rbac,worker=fixture(task="32345678-1234-4234-8234-123456789abc",
                                       key="lease-idempotency-key-0003")
        fresh=acquire_lease(self.db,other,auth,rbac,worker,now=NOW+timedelta(seconds=121))
        self.assertEqual(fresh["state"],"ACTIVE")

    def test_completion_requires_worker_and_fencing_token(self):
        result=self.acquire()
        with self.assertRaisesRegex(LeaseError,"current worker"):
            transition_lease(self.db,result["lease_id"],"COMPLETED",WORKER,result["fencing_token"]+1,now=NOW)
        completed=transition_lease(self.db,result["lease_id"],"COMPLETED",WORKER,result["fencing_token"],now=NOW)
        self.assertEqual(completed["state"],"COMPLETED")

    def test_revocation_releases_resources(self):
        result=self.acquire()
        revoked=transition_lease(self.db,result["lease_id"],"REVOKED",now=NOW)
        self.assertEqual(revoked["state"],"REVOKED")
        other,auth,rbac,worker=fixture(task="42345678-1234-4234-8234-123456789abc",
                                       key="lease-idempotency-key-0004")
        self.assertEqual(acquire_lease(self.db,other,auth,rbac,worker,now=NOW)["state"],"ACTIVE")

    def _run_concurrent_requests(self, requests):
        with tempfile.TemporaryDirectory() as directory:
            path=os.path.join(directory,"leases.sqlite3")
            setup=sqlite3.connect(path,isolation_level=None)
            initialize_store(setup)
            setup.close()
            barrier=threading.Barrier(len(requests))
            outcomes=[]
            def run(item):
                req,auth,rbac,worker=item
                db=sqlite3.connect(path,timeout=15,isolation_level=None)
                db.execute("PRAGMA foreign_keys=ON")
                db.execute("PRAGMA busy_timeout=15000")
                try:
                    barrier.wait(timeout=5)
                    outcomes.append(acquire_lease(db,req,auth,rbac,worker,now=NOW))
                except Exception as exc:
                    outcomes.append(exc)
                finally:
                    db.close()
            threads=[threading.Thread(target=run,args=(item,)) for item in requests]
            for thread in threads: thread.start()
            for thread in threads: thread.join(timeout=20)
            self.assertTrue(all(not thread.is_alive() for thread in threads),"concurrent lease operation timed out")
            return outcomes

    def test_concurrent_conflicting_resource_has_one_winner(self):
        first=fixture(task="72345678-1234-4234-8234-123456789abc",
                      key="lease-idempotency-key-0007")
        second=fixture(task="82345678-1234-4234-8234-123456789abc",
                       key="lease-idempotency-key-0008")
        first[0]["resource_keys"]=["shared:device-01"]
        second[0]["resource_keys"]=["shared:device-01"]
        outcomes=self._run_concurrent_requests([first,second])
        self.assertEqual(sum(isinstance(x,dict) for x in outcomes),1)
        self.assertEqual(sum(isinstance(x,LeaseError) for x in outcomes),1)

    def test_concurrent_idempotent_request_returns_same_lease(self):
        item=fixture(task="92345678-1234-4234-8234-123456789abc",
                     key="lease-idempotency-key-0009")
        outcomes=self._run_concurrent_requests([item,item])
        self.assertEqual(len(outcomes),2)
        self.assertTrue(all(isinstance(x,dict) for x in outcomes))
        self.assertEqual(outcomes[0]["lease_id"],outcomes[1]["lease_id"])

    def test_fencing_tokens_increase_monotonically(self):
        first=self.acquire()
        transition_lease(self.db,first["lease_id"],"COMPLETED",WORKER,first["fencing_token"],now=NOW)
        other,auth,rbac,worker=fixture(task="52345678-1234-4234-8234-123456789abc",
                                       key="lease-idempotency-key-0005")
        second=acquire_lease(self.db,other,auth,rbac,worker,now=NOW)
        self.assertGreater(second["fencing_token"],first["fencing_token"])

if __name__=="__main__":
    unittest.main()
