#!/usr/bin/env python3
"""GHSA-vc5r-3hx8-49rp: LFS tokens stay on their own https host; hrefs must be http(s).

`GITHUB_TOKEN` used to be sent to any scanned host, and a server-supplied `file://` href was
opened, copying local files into the scan tree.
"""

import json
import os
import sys
import urllib.request

ROOT = __import__("pathlib").Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from repobeagle.fetch import _git_auth, _lfs_download

fail = 0


def check(name, ok):
    global fail
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        fail = 1


class Resp:
    def __init__(self, payload):
        self.payload = payload

    def read(self, n=-1):
        return self.payload

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def lfs(base, href="https://cdn.example/obj", env=None):
    calls = []

    def fake(req, timeout=None):
        calls.append(req)
        if len(calls) == 1:
            body = json.dumps(
                {"objects": [{"actions": {"download": {"href": href, "header": {"X-Extra": "1"}}}}]}
            ).encode()
        else:
            body = b"abcdef"
        return Resp(body)

    old = urllib.request.urlopen
    saved = {
        k: os.environ.get(k)
        for k in (
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "HF_TOKEN",
            "HUGGING_FACE_HUB_TOKEN",
            "MODELSCOPE_API_TOKEN",
        )
    }
    urllib.request.urlopen = fake
    try:
        for k in saved:
            os.environ.pop(k, None)
        for k, v in (env or {}).items():
            os.environ[k] = v
        got = _lfs_download(base, "oid", 6)
        return got, calls[0].headers.get("Authorization")
    finally:
        urllib.request.urlopen = old
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


gh = {"GITHUB_TOKEN": "ghp_repo_scope"}
got, auth = lfs("https://github.com/o/r.git", env=gh)
check(
    "lfs: github.com over https receives the token",
    auth == "Bearer ghp_repo_scope"
    and got[0] == "https://cdn.example/obj"
    and got[1] == {"X-Extra": "1"},
)
check(
    "lfs: an attacker host does not receive the token",
    lfs("https://evil.example/o/r.git", env=gh)[1] is None,
)
check(
    "lfs: github.com over plain http does not receive the token",
    lfs("http://github.com/o/r.git", env=gh)[1] is None,
)
check(
    "lfs: a lookalike suffix host does not receive the HF token",
    lfs("https://evilhuggingface.co/a/b.git", env={"HF_TOKEN": "hf_x"})[1] is None,
)
check(
    "lfs: huggingface.co receives the HF token",
    lfs("https://huggingface.co/a/b.git", env={"HF_TOKEN": "hf_x"})[1] == "Bearer hf_x",
)
check(
    "lfs: a huggingface.co subdomain receives the HF token",
    lfs("https://cdn.huggingface.co/a/b.git", env={"HF_TOKEN": "hf_x"})[1] == "Bearer hf_x",
)
ms = {"MODELSCOPE_API_TOKEN": "ms_x"}
check(
    "lfs: modelscope.ai receives the ModelScope token",
    lfs("https://www.modelscope.ai/a/b.git", env=ms)[1] == "Bearer ms_x",
)
check(
    "lfs: a modelscope.cn subdomain receives the ModelScope token",
    lfs("https://lfs.modelscope.cn/a/b.git", env=ms)[1] == "Bearer ms_x",
)
check(
    "lfs: a lookalike modelscope host does not receive the ModelScope token",
    lfs("https://evilmodelscope.ai/a/b.git", env=ms)[1] is None,
)
check(
    "lfs: a lookalike modelscope subdomain does not receive the ModelScope token",
    lfs("https://modelscope.ai.evil.com/a/b.git", env=ms)[1] is None,
)

for href in ("file:///etc/passwd", "ftp://host/x"):
    try:
        lfs("https://github.com/o/r.git", href=href)
        ok = False
    except ValueError:
        ok = True
    check(f"lfs: the server-supplied href {href.split(':')[0]}:// is refused", ok)

saved = {k: os.environ.get(k) for k in ("HF_TOKEN", "MODELSCOPE_API_TOKEN")}
os.environ.update(HF_TOKEN="hf_x", MODELSCOPE_API_TOKEN="ms_x")
try:
    check(
        "clone: huggingface.co authenticates as hf:<token>",
        _git_auth("huggingface.co", "https") == ("hf", "hf_x"),
    )
    check(
        "clone: modelscope.ai authenticates as oauth2:<token>",
        _git_auth("www.modelscope.ai", "https") == ("oauth2", "ms_x"),
    )
    check(
        "clone: a github.com remote does not take a model-hub token",
        _git_auth("github.com", "https") == (None, None),
    )
    check(
        "clone: modelscope over plain http does not authenticate",
        _git_auth("modelscope.ai", "http") == (None, None),
    )
finally:
    for k, v in saved.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
sys.exit(fail)
