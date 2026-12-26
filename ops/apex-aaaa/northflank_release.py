"""Offline Northflank shadow release review. No registry, credentials or deploy API.

Run against the local image and logs from one trusted CI build. The image ID
is the Docker config digest, not a registry manifest digest. A separate review
after publication must pin both remote manifests before changing the service.
"""
import argparse
import json
from pathlib import Path
import re
import sys

SERVICE = "sam-apex-warm-shadow"
PACKAGE = "ghcr.io/seven-angels-massage/sam-apex-resident-shadow"
RUNS = {"full-1":5, "full-2":5, "light-1":65, "light-2":5}


def require(ok):
    if not ok:
        raise ValueError("Shadow release held")


def check_run(name, log):
    lines = log.splitlines()
    mode = name.split("-")[0]
    def field(key):
        return [line.split()[1:] for line in lines if line.startswith(key+" ")]
    require(field("RESIDENT_APEX_TTL_VERIFIED") == [["60"]])
    require(field("RESIDENT_BROKER_BOOT_VERIFIED") == [["1","1"]])
    require(field("RESIDENT_SHADOW_STARTUP") == [[mode]])
    require(field("RESIDENT_SHADOW_QUALIFIED") == [[str(RUNS[name])]])
    require(field("RESIDENT_SHADOW_STOP_VERIFIED") == [["32"],["4"],["25"]])
    require("RESIDENT_SHADOW_CYCLE_HELD" not in log)
    cycles = field("RESIDENT_SHADOW_CYCLE_VERIFIED")
    require(cycles and cycles[0] == ["1"])
    if RUNS[name] >= 65:
        require(["2"] in cycles and field("RESIDENT_SHADOW_ALIVE"))
    ready, = field("RESIDENT_SHADOW_READY")
    require(len(ready)==4 and ready[2:]==["synthetic-only","all-stopped"] and 0<float(ready[1])<=90)
    first, last = field("RESIDENT_BROKER_PROCESS")
    require(first[0]==last[0] and int(last[1])>int(first[1])>0)
    operations = field("BROKER_RUNTIME")
    expected = {(i,m) for i in ("4","25","32") for m in ("START","STOP")} if mode=="full" else set()
    require(len(operations)==len(expected) and {(i,m) for i,m,_ in operations}==expected)
    require(all(0 <= float(seconds) < 10 for _,_,seconds in operations))
    peak, = re.findall(r"^RESIDENT_RESOURCE memory\.peak '(\d+)'$",log,re.M)
    events, = re.findall(r"^RESIDENT_RESOURCE memory\.events '([^']+)'$",log,re.M)
    require(0 < int(peak) <= 256000000 and "oom_kill 0" in events.split("\\n"))
    return int(peak)


def prepare(revision, image, logs):
    require(re.fullmatch("[0-9a-f]{40}",revision) and revision!="0"*40)
    require(image["Os"]=="linux" and image["Architecture"]=="amd64")
    cfg = image["Config"]
    labels = cfg["Labels"]
    require(labels["org.opencontainers.image.revision"]==revision and
            labels["org.opencontainers.image.source"]=="https://github.com/Seven-Angels-Massage/sevenangelsmassage"
            and labels["com.sevenangelsmassage.apex.mode"]=="synthetic-only")
    require(cfg["User"]=="10001:10001" and cfg["Entrypoint"]==["python","-u","/fixture/resident_shadow.py"]
            and not cfg.get("Cmd") and not cfg.get("Volumes"))
    require(re.fullmatch("sha256:[a-f0-9]{64}",image["Id"]) and image["Id"]!="sha256:"+"0"*64)
    require(set(logs)==set(RUNS))
    return {"service":SERVICE,"revision":revision,"local_image":image["Id"],
            "peak_bytes":max(check_run(k,logs[k]) for k in RUNS),
            "cpu_milli":100,"memory_bytes":256000000,"instances":1,
            "mode":"synthetic-only","publish":False,"deploy":False,"dns_write":False}


def compare_manifests(review, revision, candidate, rollback):
    """Compare trusted registry and previous-service receipts without changing either."""
    require(review["revision"]==revision and review["service"]==SERVICE and
            review["mode"]=="synthetic-only" and review["deploy"] is False and review["dns_write"] is False)
    for entry in (candidate,rollback):
        require(entry["package"]==PACKAGE and re.fullmatch("sha256:[0-9a-f]{64}",entry["digest"])
                and entry["digest"]!="sha256:"+"0"*64)
    require(candidate["revision"]==revision and candidate["config"]==review["local_image"])
    require(candidate["digest"] != rollback["digest"] and rollback["service"]==SERVICE)
    return {k:PACKAGE+"@"+v["digest"] for k,v in [("candidate",candidate),("rollback",rollback)]}


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision")
    parser.add_argument("logs",type=Path)
    args=parser.parse_args()
    try:
        image, = json.load(sys.stdin)
        logs = {n:(args.logs/("resident-"+n+".log")).read_text() for n in RUNS}
        print(json.dumps(prepare(args.revision,image,logs),sort_keys=True))
    except (ValueError,KeyError,TypeError,OSError,IndexError):
        sys.exit("Shadow release held")
