import unittest
import northflank_release as release

REV = "c"*40
def log(name):
    mode=name.split("-")[0]
    lines=["RESIDENT_APEX_TTL_VERIFIED 60","RESIDENT_BROKER_BOOT_VERIFIED 1 1","RESIDENT_SHADOW_STARTUP "+mode]
    if mode=="full":
        lines += ["BROKER_RUNTIME "+i+" "+m+" 0.5" for i in ("32","4","25") for m in ("STOP","START")]
    lines += ["RESIDENT_SHADOW_STOP_VERIFIED "+i for i in ("32","4","25")]
    lines += ["RESIDENT_SHADOW_CYCLE_VERIFIED 1","RESIDENT_BROKER_PROCESS 2 10",
              "RESIDENT_SHADOW_READY 1 16.1 synthetic-only all-stopped"]
    if name=="light-1":
        lines += ["RESIDENT_SHADOW_CYCLE_VERIFIED 2","RESIDENT_SHADOW_ALIVE 1 60"]
    return "\n".join(lines+["RESIDENT_BROKER_PROCESS 2 40","RESIDENT_SHADOW_QUALIFIED "+str(release.RUNS[name]),
                           "RESIDENT_RESOURCE memory.peak '140000000'",r"RESIDENT_RESOURCE memory.events 'oom 0\noom_kill 0'"])


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.logs={n:log(n) for n in release.RUNS}
        self.image={"Id":"sha256:"+"1"*64,"Os":"linux","Architecture":"amd64",
          "Config":{"User":"10001:10001","Entrypoint":["python","-u","/fixture/resident_shadow.py"],
           "Labels":{"org.opencontainers.image.revision":REV,
             "org.opencontainers.image.source":"https://github.com/Seven-Angels-Massage/sevenangelsmassage",
             "com.sevenangelsmassage.apex.mode":"synthetic-only"}}}

    def test_every_start_requires_exactly_one_current_ttl_marker(self):
        for name, body in self.logs.items():
            for replacement in ("", "RESIDENT_APEX_TTL_VERIFIED 900", "RESIDENT_APEX_TTL_VERIFIED 60\nRESIDENT_APEX_TTL_VERIFIED 60"):
                with self.subTest(name=name,replacement=replacement), self.assertRaises(ValueError):
                    release.check_run(name,body.replace("RESIDENT_APEX_TTL_VERIFIED 60",replacement))

    def test_only_a_non_deploying_review_with_distinct_rollback(self):
        plan=release.prepare(REV,self.image,self.logs)
        self.assertFalse(plan['deploy'] or plan['publish'] or plan['dns_write'])
        a=dict(package=release.PACKAGE,revision=REV,config=self.image['Id'],digest='sha256:'+'2'*64)
        b=dict(package=release.PACKAGE,service=release.SERVICE,digest='sha256:'+'3'*64)
        self.assertTrue(release.compare_manifests(plan,REV,a,b)['candidate'].endswith(a['digest']))
        for change in [dict(config=b['digest']),dict(digest=b['digest']),dict(digest='latest'),dict(revision='d'*40)]:
            with self.assertRaises(ValueError):
                release.compare_manifests(plan,REV,{**a,**change},b)

    def test_wrong_source_entrypoint_and_missed_restart_are_held(self):
        with self.assertRaises(ValueError):
            release.prepare('e'*40,self.image,self.logs)
        for prev,new in [('oom_kill 0','oom_kill 1'),('140000000','260000000'),
                         ('VERIFIED 2\n','VERIFIED 3\n'),('BROKER_PROCESS 2 40','BROKER_PROCESS 9 40'),
                         ('16.1','99.5'),('all-stopped','standby'),('BOOT_VERIFIED','missing')]:
            with self.subTest(prev=prev), self.assertRaises(ValueError):
                release.check_run('light-1',self.logs['light-1'].replace(prev,new))
        self.image['Config']['Entrypoint']=['python','controller.py']
        with self.assertRaises(ValueError):
            release.prepare(REV,self.image,self.logs)
