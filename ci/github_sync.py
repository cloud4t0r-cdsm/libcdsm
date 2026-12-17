#!/usr/bin/env python3
"""Synchronisation GitLab local -> miroir GitHub CDSM.

Commandes :
  mirror   pousse main ou le tag courant vers GitHub
  release  cree/met a jour la GitHub Release du tag et upload les RPM
  issues   synchronise les issues GitHub <-> GitLab (titre/corps a l'import,
           commentaires et etat ouvert/ferme dans les deux sens)

Script outillage CI, sans dependance externe (stdlib Python 3 uniquement).
"""
import base64
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

GITHUB_API = "https://api.github.com"
GITHUB_UPLOADS = "https://uploads.github.com"
GITLAB_API = os.environ.get("CI_API_V4_URL", "https://gitlab.cloud4t0r.freeddns.org/api/v4").rstrip("/")
GITHUB_ORG = os.environ.get("GITHUB_ORG", "cloud4t0r-cdsm")
REPO_NAME = os.environ.get("GITHUB_REPO") or os.environ.get("CI_PROJECT_NAME") or Path.cwd().name
GITHUB_REPO = f"{GITHUB_ORG}/{REPO_NAME}"
GITLAB_PROJECT_ID = os.environ.get("CI_PROJECT_ID", "")

SYNC_RE = re.compile(r"<!--\s*github-sync:\s*(\{.*?\})\s*-->", re.S)
GH_COMMENT_RE = re.compile(r"<!--\s*github-comment:\s*(\d+)\s*-->")
GL_NOTE_RE = re.compile(r"<!--\s*gitlab-note:\s*(\d+)\s*-->")
# Ancien marqueur eventuel (compatibilite).
GH_ISSUE_OLD_RE = re.compile(r"<!--\s*github-issue:\s*[^#\s]+#(\d+)\s*-->")
SPR_RE = re.compile(r"<!--\s*github-sync-pr:\s*(\{.*?\})\s*-->", re.S)
GH_PR_COMMENT_RE = re.compile(r"<!--\s*github-pr-comment:\s*(\d+)\s*-->")
GH_PR_REVIEW_RE = re.compile(r"<!--\s*github-pr-review:\s*(\d+)\s*-->")
GH_PR_REVIEW_COMMENT_RE = re.compile(r"<!--\s*github-pr-review-comment:\s*(\d+)\s*-->")
GL_MR_NOTE_RE = re.compile(r"<!--\s*gitlab-mr-note:\s*(\d+)\s*-->")
SYNC_STATE_RE = re.compile(r"<!--\s*(?:github|gitlab)-sync-state\s*-->")
GH_MR_IMPORT_RE = re.compile(
    r"<!--\s*(github-pr-comment|github-pr-review|github-pr-review-comment):\s*(\d+)\s*-->")


def log(msg):
    print(f"sync[{REPO_NAME}]: {msg}", flush=True)


def require_env(name):
    val = os.environ.get(name, "")
    if not val:
        raise SystemExit(f"sync: variable {name} manquante")
    return val


def http_request(url, method="GET", token=None, token_header="Authorization",
                 json_body=None, raw_body=None, headers=None, timeout=60):
    hdrs = {
        "User-Agent": "cdsm-gitlab-github-sync",
        "Accept": "application/vnd.github+json",
    }
    if token:
        hdrs[token_header] = token if token_header != "Authorization" else f"Bearer {token}"
    if headers:
        hdrs.update(headers)
    data = None
    if json_body is not None:
        data = json.dumps(json_body).encode()
        hdrs["Content-Type"] = "application/json"
    elif raw_body is not None:
        data = raw_body
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read()
            hdr = {k.lower(): v for k, v in resp.headers.items()}
            if "json" in hdr.get("content-type", ""):
                parsed = json.loads(body) if body else None
            else:
                try:
                    parsed = json.loads(body) if body else None
                except Exception:
                    parsed = body.decode(errors="replace")
            return resp.status, parsed, hdr
    except urllib.error.HTTPError as e:
        body = e.read()
        try:
            parsed = json.loads(body) if body else None
        except Exception:
            parsed = body.decode(errors="replace")
        return e.code, parsed, {k.lower(): v for k, v in e.headers.items()}


def gh_api(path, method="GET", token=None, **kwargs):
    url = path if path.startswith("http") else GITHUB_API + path
    return http_request(url, method=method, token=token, **kwargs)


def gl_api(path, method="GET", token=None, **kwargs):
    url = path if path.startswith("http") else GITLAB_API + path
    return http_request(url, method=method, token=token, token_header="PRIVATE-TOKEN", **kwargs)


def gh_paginate(path, token):
    url = path if path.startswith("http") else GITHUB_API + path
    out = []
    while url:
        status, data, hdr = gh_api(url, token=token)
        if status != 200:
            raise RuntimeError(f"GitHub GET {url} -> {status}: {data}")
        if isinstance(data, list):
            out.extend(data)
        else:
            return data
        nxt = None
        for part in hdr.get("link", "").split(","):
            if 'rel="next"' in part:
                nxt = part.split(";", 1)[0].strip().strip("<>")
        url = nxt
    return out


def gl_paginate(path, token):
    sep = "&" if "?" in path else "?"
    page = 1
    out = []
    while True:
        url = f"{GITLAB_API}{path}{sep}per_page=100&page={page}"
        status, data, hdr = gl_api(url, token=token)
        if status != 200:
            raise RuntimeError(f"GitLab GET {url} -> {status}: {data}")
        if not isinstance(data, list):
            return data
        out.extend(data)
        if len(data) < 100:
            return out
        page += 1
        if page > 100:
            raise RuntimeError(f"GitLab pagination trop longue: {path}")


def git_env_with_basic_auth(host, username, token):
    env = os.environ.copy()
    auth = base64.b64encode(f"{username}:{token}".encode()).decode()
    env["GIT_CONFIG_COUNT"] = "1"
    env["GIT_CONFIG_KEY_0"] = f"http.https://{host}/.extraheader"
    env["GIT_CONFIG_VALUE_0"] = f"AUTHORIZATION: basic {auth}"
    return env


def git_env_with_github_token(token):
    return git_env_with_basic_auth("github.com", "x-access-token", token)


def git_env_with_gitlab_token(token):
    host = urllib.parse.urlparse(GITLAB_API).netloc
    return git_env_with_basic_auth(host, "oauth2", token)


def gitlab_project_git_url():
    host = urllib.parse.urlparse(GITLAB_API).netloc
    base = os.environ.get("CI_PROJECT_URL") or f"https://{host}/cdsm/{REPO_NAME}"
    return base.rstrip("/") + ".git"


def run_git(args, env=None, check=True):
    return subprocess.run(["git", *args], env=env, check=check,
                          text=True, capture_output=True)


def cmd_mirror():
    token = require_env("GITHUB_SYNC_TOKEN")
    url = f"https://github.com/{GITHUB_REPO}.git"
    env = git_env_with_github_token(token)
    tag = os.environ.get("CI_COMMIT_TAG", "")
    branch = os.environ.get("CI_COMMIT_BRANCH", "")
    sha = subprocess.run(["git", "rev-parse", "HEAD"], check=True,
                         text=True, capture_output=True).stdout.strip()

    if tag:
        # Verifie si le tag existe deja cote GitHub et pointe bien sur ce commit.
        ls = run_git(["ls-remote", url, f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}"], env=env)
        remote_commit = ""
        for line in ls.stdout.splitlines():
            parts = line.split()
            if len(parts) != 2:
                continue
            ref = parts[1]
            if ref.endswith("^{}"):
                remote_commit = parts[0]
            elif not remote_commit:
                remote_commit = parts[0]
        if remote_commit:
            if remote_commit != sha:
                raise SystemExit(
                    f"sync: le tag {tag} existe sur GitHub sur {remote_commit[:8]}, attendu {sha[:8]}")
            log(f"tag {tag} deja present sur GitHub ({sha[:8]})")
            return
        local_tag = run_git(["show-ref", "--verify", "--quiet", f"refs/tags/{tag}"], env=env, check=False)
        refspec = f"refs/tags/{tag}:refs/tags/{tag}" if local_tag.returncode == 0 else f"{sha}:refs/tags/{tag}"
        run_git(["push", url, refspec], env=env)
        log(f"tag {tag} pousse vers GitHub ({sha[:8]})")
        return

    if branch == "main":
        # Clone CI souvent shallow : tente de le completer pour un push fiable.
        run_git(["fetch", "--unshallow"], env=env, check=False)
        run_git(["push", url, "HEAD:refs/heads/main"], env=env)
        log(f"main pousse vers GitHub ({sha[:8]})")
        return

    log(f"ref ignoree pour le miroir: branche={branch or '-'} tag={tag or '-'}")


def release_notes(tag):
    override = os.environ.get("RELEASE_NOTES_FILE", "")
    candidates = []
    if override:
        candidates.append(Path(override))
    candidates.append(Path(f"docs/releases/{tag}.md"))
    for path in candidates:
        if path.is_file():
            return path.read_text()
    return f"Release {tag}.\n\nRPM x86_64 disponible(s) dans les assets de cette release.\n"


def cmd_release():
    token = require_env("GITHUB_SYNC_TOKEN")
    tag = os.environ.get("CI_COMMIT_TAG", "")
    if not tag:
        log("pas de tag, release ignoree")
        return

    repo_name = REPO_NAME
    existing_status, existing, _ = gh_api(
        f"/repos/{GITHUB_REPO}/releases/tags/{urllib.parse.quote(tag)}", token=token)
    if existing_status not in (200, 404):
        raise RuntimeError(f"GitHub GET release -> {existing_status}: {existing}")

    body = release_notes(tag)
    name = f"{repo_name} {tag}"
    if existing_status == 200:
        release = existing
        if release.get("body") != body or release.get("name") != name:
            status, updated, _ = gh_api(
                f"/repos/{GITHUB_REPO}/releases/{release['id']}", method="PATCH",
                token=token, json_body={"name": name, "body": body})
            if status not in (200, 201):
                raise RuntimeError(f"GitHub PATCH release -> {status}: {updated}")
            log(f"release GitHub {tag} mise a jour")
        else:
            log(f"release GitHub {tag} deja a jour")
    else:
        status, release, _ = gh_api(
            f"/repos/{GITHUB_REPO}/releases", method="POST", token=token,
            json_body={"tag_name": tag, "name": name, "body": body,
                       "draft": False, "prerelease": False})
        if status not in (200, 201):
            raise RuntimeError(
                f"GitHub POST release -> {status}: {release} (le tag {tag} est-il pousse ?)")
        log(f"release GitHub {tag} creee")

    rpm_dir = Path(os.environ.get("RPM_DIR", "rpm"))
    pattern = os.environ.get("RPM_GLOB", f"{repo_name}-*.rpm")
    files = sorted(rpm_dir.glob(pattern)) if rpm_dir.is_dir() else []
    if not files:
        raise SystemExit(f"sync: aucun RPM trouve ({rpm_dir}/{pattern}) pour la release {tag}")

    assets = gh_paginate(f"/repos/{GITHUB_REPO}/releases/{release['id']}/assets", token)
    by_name = {a["name"]: a for a in assets}
    replace = os.environ.get("GITHUB_REPLACE_ASSETS", "0") == "1"
    for f in files:
        if f.name in by_name:
            if not replace:
                log(f"asset {f.name} deja present, ignore")
                continue
            status, _, _ = gh_api(
                f"/repos/{GITHUB_REPO}/releases/assets/{by_name[f.name]['id']}",
                method="DELETE", token=token)
            if status not in (204, 404):
                raise RuntimeError(f"GitHub DELETE asset {f.name} -> {status}")
        url = (f"{GITHUB_UPLOADS}/repos/{GITHUB_REPO}/releases/{release['id']}/assets"
               f"?name={urllib.parse.quote(f.name)}")
        status, resp, _ = http_request(
            url, method="POST", token=token, raw_body=f.read_bytes(),
            headers={"Content-Type": "application/x-rpm"}, timeout=300)
        if status not in (200, 201):
            raise RuntimeError(f"GitHub upload asset {f.name} -> {status}: {resp}")
        log(f"asset {f.name} uploade ({f.stat().st_size} octets)")


def split_marker(description):
    """Retourne (corps_sans_marker, meta ou None)."""
    if not description:
        return "", None
    match = SYNC_RE.search(description)
    if match:
        try:
            meta = json.loads(match.group(1))
        except ValueError:
            meta = None
        return SYNC_RE.sub("", description).rstrip(), meta
    old = GH_ISSUE_OLD_RE.search(description)
    if old:
        return GH_ISSUE_OLD_RE.sub("", description).rstrip(), {"number": int(old.group(1))}
    return description.rstrip(), None


def attach_marker(description, meta):
    body, _ = split_marker(description)
    marker = "<!-- github-sync: " + json.dumps(meta, separators=(",", ":"), sort_keys=True) + " -->"
    return (body + "\n\n" + marker).strip()


def gitlab_issue_state(issue):
    return "open" if issue.get("state") == "opened" else "closed"


def ensure_github_label(token):
    prefix = f"/projects/{GITLAB_PROJECT_ID}"
    labels = gl_paginate(f"{prefix}/labels", token)
    if any(l.get("name") == "github" for l in labels):
        return
    status, data, _ = gl_api(f"{prefix}/labels", method="POST", token=token,
                             json_body={"name": "github", "color": "#1f883d"})
    if status not in (200, 201, 409):
        raise RuntimeError(f"GitLab creation label github -> {status}: {data}")


def gl_notes(token, iid):
    prefix = f"/projects/{GITLAB_PROJECT_ID}"
    return gl_paginate(f"{prefix}/issues/{iid}/notes?sort=asc&order_by=created_at", token)


def gl_note_marker(note, regex):
    body = note.get("body") or ""
    m = regex.search(body)
    return int(m.group(1)) if m else None


def cmd_issues():
    github_token = require_env("GITHUB_SYNC_TOKEN")
    gitlab_token = require_env("GITLAB_SYNC_TOKEN")
    if not GITLAB_PROJECT_ID:
        raise SystemExit("sync: CI_PROJECT_ID manquant")
    prefix = f"/projects/{GITLAB_PROJECT_ID}"
    ensure_github_label(gitlab_token)

    gh_issues = gh_paginate(
        f"/repos/{GITHUB_REPO}/issues?state=all&per_page=100&sort=updated&direction=asc",
        github_token)
    gh_issues = [i for i in gh_issues if "pull_request" not in i]
    log(f"{len(gh_issues)} issue(s) GitHub (hors PR) a examiner")

    gl_issues = gl_paginate(f"{prefix}/issues?scope=all&state=all", gitlab_token)
    by_number = {}
    for gl in gl_issues:
        body, meta = split_marker(gl.get("description") or "")
        if meta and meta.get("number") and meta.get("repo", GITHUB_REPO) == GITHUB_REPO:
            by_number[int(meta["number"])] = (gl, meta)

    for gh in gh_issues:
        number = int(gh["number"])
        gh_state = "closed" if gh.get("state") == "closed" else "open"
        html_url = gh.get("html_url", "")
        mapping = by_number.get(number)

        if mapping is None:
            body = (gh.get("body") or "").rstrip()
            meta = {"repo": GITHUB_REPO, "number": number, "state": gh_state}
            description = (body + f"\n\n---\nSuivi depuis GitHub : {html_url}\n" +
                           "<!-- github-sync: " + json.dumps(meta, separators=(",", ":"), sort_keys=True) + " -->").strip()
            status, created, _ = gl_api(
                f"{prefix}/issues", method="POST", token=gitlab_token,
                json_body={"title": gh["title"], "description": description, "labels": "github"})
            if status not in (200, 201):
                raise RuntimeError(f"GitLab creation issue GitHub #{number} -> {status}: {created}")
            gl = created
            meta = meta
            log(f"issue GitHub #{number} importee -> GitLab #{gl['iid']}")
            gl_state = gh_state
            description_cur = description
        else:
            gl, meta = mapping
            gl_state = gitlab_issue_state(gl)
            last = meta.get("state", gh_state)
            description_cur = gl.get("description") or ""
            new_state = last
            if gh_state == gl_state:
                new_state = gh_state
            elif gh_state != last and gl_state == last:
                # Changement cote GitHub -> GitLab.
                action = "close" if gh_state == "closed" else "reopen"
                status, updated, _ = gl_api(
                    f"{prefix}/issues/{gl['iid']}", method="PUT", token=gitlab_token,
                    json_body={"state_event": action})
                if status != 200:
                    raise RuntimeError(f"GitLab maj etat issue #{gl['iid']} -> {status}: {updated}")
                log(f"GitHub #{number} {gh_state} -> GitLab #{gl['iid']} {action}")
                new_state = gh_state
                gl_state = gh_state
            elif gl_state != last and gh_state == last:
                # Changement cote GitLab -> GitHub.
                status, updated, _ = gh_api(
                    f"/repos/{GITHUB_REPO}/issues/{number}", method="PATCH",
                    token=github_token, json_body={"state": gl_state})
                if status != 200:
                    raise RuntimeError(f"GitHub maj etat #{number} -> {status}: {updated}")
                log(f"GitLab #{gl['iid']} {gl_state} -> GitHub #{number}")
                new_state = gl_state
            else:
                # Les deux cotes ont change : GitLab prioritaire (source de verite).
                if gl_state != gh_state:
                    status, updated, _ = gh_api(
                        f"/repos/{GITHUB_REPO}/issues/{number}", method="PATCH",
                        token=github_token, json_body={"state": gl_state})
                    if status != 200:
                        raise RuntimeError(f"GitHub maj etat conflit #{number} -> {status}: {updated}")
                    log(f"conflit etat GitHub #{number} -> GitLab #{gl['iid']} ({gl_state})")
                new_state = gl_state
                gh_state = gl_state
            if new_state != last:
                meta["state"] = new_state
                new_desc = attach_marker(description_cur, meta)
                status, updated, _ = gl_api(
                    f"{prefix}/issues/{gl['iid']}", method="PUT", token=gitlab_token,
                    json_body={"description": new_desc})
                if status != 200:
                    raise RuntimeError(f"GitLab maj marker issue #{gl['iid']} -> {status}: {updated}")
                description_cur = new_desc
            by_number[number] = (gl, meta)

        iid = gl["iid"]
        notes = [n for n in gl_notes(gitlab_token, iid) if not n.get("system")]
        gh_comments = gh_paginate(
            f"/repos/{GITHUB_REPO}/issues/{number}/comments?per_page=100", github_token)

        imported_ids = set()
        for n in notes:
            cid = gl_note_marker(n, GH_COMMENT_RE)
            if cid is not None:
                imported_ids.add(cid)
        for c in gh_comments:
            cid = int(c["id"])
            body = c.get("body") or ""
            if GL_NOTE_RE.search(body):
                continue
            if cid in imported_ids:
                continue
            author = (c.get("user") or {}).get("login", "github")
            gl_body = f"**@{author}** (GitHub) :\n\n{body}\n\n<!-- github-comment: {cid} -->"
            status, created, _ = gl_api(
                f"{prefix}/issues/{iid}/notes", method="POST", token=gitlab_token,
                json_body={"body": gl_body})
            if status not in (200, 201):
                raise RuntimeError(f"GitLab note issue #{iid} -> {status}: {created}")
            log(f"commentaire GitHub {cid} (issue #{number}) importe -> GitLab note {created.get('id')}")

        pushed_ids = set()
        for c in gh_comments:
            nid = gl_note_marker({"body": c.get("body") or ""}, GL_NOTE_RE)
            if nid is not None:
                pushed_ids.add(nid)
        for n in notes:
            if GH_COMMENT_RE.search(n.get("body") or ""):
                continue
            nid = int(n["id"])
            if nid in pushed_ids:
                continue
            author = (n.get("author") or {}).get("username", "gitlab")
            gh_body = f"**@{author}** (GitLab) :\n\n{n.get('body') or ''}\n\n<!-- gitlab-note: {nid} -->"
            status, created, _ = gh_api(
                f"/repos/{GITHUB_REPO}/issues/{number}/comments", method="POST",
                token=github_token, json_body={"body": gh_body})
            if status not in (200, 201):
                raise RuntimeError(f"GitHub commentaire issue #{number} -> {status}: {created}")
            log(f"note GitLab {nid} (issue #{iid}) poussee -> GitHub comment {created.get('id')}")


def ensure_label(token, name, color):
    prefix = f"/projects/{GITLAB_PROJECT_ID}"
    labels = gl_paginate(f"{prefix}/labels", token)
    if any(l.get("name") == name for l in labels):
        return
    status, data, _ = gl_api(f"{prefix}/labels", method="POST", token=token,
                             json_body={"name": name, "color": color})
    if status not in (200, 201, 409):
        raise RuntimeError(f"GitLab creation label {name} -> {status}: {data}")


def pr_marker_meta(description):
    if not description:
        return None
    match = SPR_RE.search(description)
    if not match:
        return None
    try:
        return json.loads(match.group(1))
    except ValueError:
        return None


def attach_pr_marker(description, meta):
    marker = "<!-- github-sync-pr: " + json.dumps(meta, separators=(",", ":"), sort_keys=True) + " -->"
    if description and SPR_RE.search(description):
        return SPR_RE.sub(lambda _m: marker, description).strip()
    return ((description or "").rstrip() + "\n\n" + marker).strip()


def mr_state(mr):
    st = mr.get("state")
    if st == "merged" or mr.get("merged_at"):
        return "merged"
    if st == "closed":
        return "closed"
    return "open"


def mr_head_sha(mr):
    sha = mr.get("sha")
    if not sha:
        sha = (mr.get("diff_refs") or {}).get("head_sha")
    return sha or ""


def push_pr_branch(github_token, gitlab_token, number):
    env_gh = git_env_with_github_token(github_token)
    gh_url = f"https://github.com/{GITHUB_REPO}.git"
    local_ref = f"refs/remotes/github-pr/pr-{number}"
    run_git(["fetch", "--no-tags", gh_url,
             f"+refs/pull/{number}/head:{local_ref}"], env=env_gh)
    sha = run_git(["rev-parse", local_ref], env=env_gh).stdout.strip()
    env_gl = git_env_with_gitlab_token(gitlab_token)
    gl_url = gitlab_project_git_url()
    run_git(["push", "--force", gl_url,
             f"{sha}:refs/heads/github/pr-{number}"], env=env_gl)
    log(f"PR #{number} branche poussee -> github/pr-{number} ({sha[:8]})")
    return sha


def target_branch_for(base_ref, gitlab_token):
    prefix = f"/projects/{GITLAB_PROJECT_ID}"
    for candidate in (base_ref, "main"):
        if not candidate:
            continue
        status, _, _ = gl_api(
            f"{prefix}/repository/branches/{urllib.parse.quote(candidate, safe='')}",
            token=gitlab_token)
        if status == 200:
            return candidate
    return "main"


def sync_mr_comments(github_token, gitlab_token, number, iid):
    prefix = f"/projects/{GITLAB_PROJECT_ID}"
    notes = [n for n in gl_paginate(
        f"{prefix}/merge_requests/{iid}/notes?sort=asc&order_by=created_at", gitlab_token)
        if not n.get("system")]
    comments = gh_paginate(
        f"/repos/{GITHUB_REPO}/issues/{number}/comments?per_page=100", github_token)
    review_comments = gh_paginate(
        f"/repos/{GITHUB_REPO}/pulls/{number}/comments?per_page=100", github_token)
    reviews = gh_paginate(
        f"/repos/{GITHUB_REPO}/pulls/{number}/reviews?per_page=100", github_token)

    imported = set()
    for n in notes:
        for m in GH_MR_IMPORT_RE.finditer(n.get("body") or ""):
            imported.add((m.group(1), int(m.group(2))))

    def add_note(body, desc):
        status, created, _ = gl_api(
            f"{prefix}/merge_requests/{iid}/notes", method="POST", token=gitlab_token,
            json_body={"body": body})
        if status not in (200, 201):
            raise RuntimeError(f"GitLab note MR !{iid} -> {status}: {created}")
        log(f"{desc} -> GitLab MR !{iid} note {created.get('id')}")

    for c in comments:
        body = c.get("body") or ""
        if GL_MR_NOTE_RE.search(body) or SYNC_STATE_RE.search(body) or not body.strip():
            continue
        cid = int(c["id"])
        if ("github-pr-comment", cid) in imported:
            continue
        author = (c.get("user") or {}).get("login", "github")
        note = f"**@{author}** (GitHub) :\n\n{body}\n\n<!-- github-pr-comment: {cid} -->"
        add_note(note, f"commentaire PR #{number} {cid}")

    for rv in reviews:
        body = rv.get("body") or ""
        if GL_MR_NOTE_RE.search(body) or SYNC_STATE_RE.search(body) or not body.strip():
            continue
        rid = int(rv["id"])
        if ("github-pr-review", rid) in imported:
            continue
        author = (rv.get("user") or {}).get("login", "github")
        rstate = rv.get("state", "COMMENTED")
        note = (f"**@{author}** (GitHub revue `{rstate}`) :\n\n{body}\n\n"
                f"<!-- github-pr-review: {rid} -->")
        add_note(note, f"revue PR #{number} {rid}")

    for rc in review_comments:
        body = rc.get("body") or ""
        if GL_MR_NOTE_RE.search(body) or SYNC_STATE_RE.search(body) or not body.strip():
            continue
        rcid = int(rc["id"])
        if ("github-pr-review-comment", rcid) in imported:
            continue
        author = (rc.get("user") or {}).get("login", "github")
        path = rc.get("path") or ""
        line = rc.get("line") or rc.get("original_line") or ""
        loc = f"`{path}:{line}`" if path else ""
        note = (f"**@{author}** (GitHub revue {loc}) :\n\n{body}\n\n"
                f"<!-- github-pr-review-comment: {rcid} -->")
        add_note(note, f"commentaire de revue PR #{number} {rcid}")

    pushed = set()
    for c in comments:
        for m in GL_MR_NOTE_RE.finditer(c.get("body") or ""):
            pushed.add(int(m.group(1)))
    for n in notes:
        if GH_MR_IMPORT_RE.search(n.get("body") or "") or SYNC_STATE_RE.search(n.get("body") or ""):
            continue
        nid = int(n["id"])
        if nid in pushed:
            continue
        body = n.get("body") or ""
        if not body.strip():
            continue
        author = (n.get("author") or {}).get("username", "gitlab")
        comment = (f"**@{author}** (GitLab MR) :\n\n{body}\n\n"
                   f"<!-- gitlab-mr-note: {nid} -->")
        status, created, _ = gh_api(
            f"/repos/{GITHUB_REPO}/issues/{number}/comments", method="POST",
            token=github_token, json_body={"body": comment})
        if status not in (200, 201):
            raise RuntimeError(f"GitHub commentaire PR #{number} -> {status}: {created}")
        log(f"note GitLab MR !{iid} {nid} poussee -> GitHub PR #{number} comment {created.get('id')}")


def close_github_pr(github_token, number, comment):
    if comment:
        comment = comment.rstrip() + "\n\n<!-- gitlab-sync-state -->"
        status, created, _ = gh_api(
            f"/repos/{GITHUB_REPO}/issues/{number}/comments", method="POST",
            token=github_token, json_body={"body": comment})
        if status not in (200, 201):
            raise RuntimeError(f"GitHub commentaire PR #{number} -> {status}: {created}")
    status, updated, _ = gh_api(
        f"/repos/{GITHUB_REPO}/pulls/{number}", method="PATCH",
        token=github_token, json_body={"state": "closed"})
    if status != 200:
        raise RuntimeError(f"GitHub fermeture PR #{number} -> {status}: {updated}")
    log(f"GitHub PR #{number} fermee")


def cmd_prs():
    github_token = require_env("GITHUB_SYNC_TOKEN")
    gitlab_token = require_env("GITLAB_SYNC_TOKEN")
    if not GITLAB_PROJECT_ID:
        raise SystemExit("sync: CI_PROJECT_ID manquant")
    prefix = f"/projects/{GITLAB_PROJECT_ID}"
    ensure_label(gitlab_token, "github-pr", "#8250df")

    prs = gh_paginate(
        f"/repos/{GITHUB_REPO}/pulls?state=all&per_page=100&sort=updated&direction=asc",
        github_token)
    mrs = gl_paginate(f"{prefix}/merge_requests?scope=all&state=all", gitlab_token)
    by_num = {}
    for mr in mrs:
        m = re.match(r"^github/pr-(\d+)$", mr.get("source_branch") or "")
        if m:
            by_num[int(m.group(1))] = mr
            continue
        meta = pr_marker_meta(mr.get("description") or "")
        if meta and meta.get("number"):
            by_num[int(meta["number"])] = mr
    log(f"{len(prs)} PR GitHub, {len(by_num)} MR miroir")

    errors = []
    for pr in prs:
        number = int(pr["number"])
        pr_merged = bool(pr.get("merged") or pr.get("merged_at"))
        pr_open = pr.get("state") == "open" and not pr_merged
        mr = by_num.get(number)
        html_url = pr.get("html_url", "")
        try:
            if mr is None:
                if not pr_open:
                    continue
                sha = push_pr_branch(github_token, gitlab_token, number)
                base_ref = (pr.get("base") or {}).get("ref") or "main"
                target = target_branch_for(base_ref, gitlab_token)
                meta = {"repo": GITHUB_REPO, "number": number, "open": True,
                        "head_sha": sha}
                body = (pr.get("body") or "").rstrip()
                author = (pr.get("user") or {}).get("login", "github")
                head = pr.get("head") or {}
                head_repo = (head.get("repo") or {}).get("full_name") or GITHUB_REPO
                head_ref = head.get("ref") or ""
                desc = (body +
                        f"\n\n---\nMiroir de la PR GitHub [{GITHUB_REPO}#{number}]({html_url})"
                        f" par @{author} (branche {head_repo}:{head_ref}).\n" +
                        "<!-- github-sync-pr: " +
                        json.dumps(meta, separators=(",", ":"), sort_keys=True) + " -->").strip()
                status, created, _ = gl_api(
                    f"{prefix}/merge_requests", method="POST", token=gitlab_token,
                    json_body={"source_branch": f"github/pr-{number}",
                               "target_branch": target,
                               "title": pr.get("title") or f"PR #{number}",
                               "description": desc,
                               "labels": "github-pr"})
                if status not in (200, 201):
                    raise RuntimeError(f"GitLab creation MR PR #{number} -> {status}: {created}")
                mr = created
                by_num[number] = mr
                log(f"PR GitHub #{number} importee -> GitLab MR !{mr['iid']} ({mr.get('web_url')})")
                sync_mr_comments(github_token, gitlab_token, number, mr["iid"])
                continue

            iid = mr["iid"]
            desc = mr.get("description") or ""
            meta = pr_marker_meta(desc) or {"repo": GITHUB_REPO, "number": number}
            meta.setdefault("repo", GITHUB_REPO)
            meta["number"] = number
            orig_meta = dict(meta)
            gl_state = mr_state(mr)
            gl_open = gl_state == "open"
            last_open = meta.get("open")
            if last_open is None:
                last_open = pr_open
            new_open = last_open

            def close_mr_with_note(reason):
                status, updated, _ = gl_api(
                    f"{prefix}/merge_requests/{iid}", method="PUT", token=gitlab_token,
                    json_body={"state_event": "close"})
                if status != 200:
                    raise RuntimeError(f"GitLab fermeture MR !{iid} -> {status}: {updated}")
                note = (f"{reason} : {html_url}.\n\n"
                        "MR miroir fermée automatiquement par la synchronisation GitHub.\n\n"
                        "<!-- github-sync-state -->")
                status, created, _ = gl_api(
                    f"{prefix}/merge_requests/{iid}/notes", method="POST",
                    token=gitlab_token, json_body={"body": note})
                if status not in (200, 201):
                    raise RuntimeError(f"GitLab note fermeture MR !{iid} -> {status}: {created}")
                mr["state"] = "closed"

            def reopen_mr():
                status, updated, _ = gl_api(
                    f"{prefix}/merge_requests/{iid}", method="PUT", token=gitlab_token,
                    json_body={"state_event": "reopen"})
                if status != 200:
                    raise RuntimeError(f"GitLab reouverture MR !{iid} -> {status}: {updated}")
                mr["state"] = "opened"

            if pr_open == gl_open:
                new_open = pr_open
            elif pr_open != last_open and gl_open == last_open:
                # Changement cote GitHub -> appliquer a GitLab.
                if pr_open:
                    if gl_state == "merged":
                        # MR deja fusionnee : on referme la PR pour converger.
                        close_github_pr(
                            github_token, number,
                            f"MR GitLab déjà mergée : {mr.get('web_url')}")
                        pr_open = False
                        new_open = False
                    else:
                        reopen_mr()
                        new_open = True
                        log(f"GitHub PR #{number} rouverte -> GitLab MR !{iid} rouverte")
                else:
                    reason = "PR GitHub fusionnée" if pr_merged else "PR GitHub fermée"
                    close_mr_with_note(reason)
                    new_open = False
                    log(f"GitHub PR #{number} fermee/fusionnee -> GitLab MR !{iid} fermee")
            elif gl_open != last_open and pr_open == last_open:
                # Changement cote GitLab -> appliquer a GitHub.
                if gl_open:
                    if pr_merged:
                        # PR deja fusionnee cote GitHub : on ferme la MR pour converger.
                        close_mr_with_note("PR GitHub déjà fusionnée")
                        new_open = False
                    else:
                        status, updated, _ = gh_api(
                            f"/repos/{GITHUB_REPO}/pulls/{number}", method="PATCH",
                            token=github_token, json_body={"state": "open"})
                        if status != 200:
                            raise RuntimeError(f"GitHub reouverture PR #{number} -> {status}: {updated}")
                        pr_open = True
                        new_open = True
                        log(f"GitLab MR !{iid} rouverte -> GitHub PR #{number} rouverte")
                else:
                    if gl_state == "merged":
                        commit = (mr.get("merge_commit_sha") or
                                  mr.get("squash_commit_sha") or "n/a")
                        comment = (f"MR GitLab mergée : {mr.get('web_url')}\n"
                                   f"Commit de merge : `{commit}`")
                    else:
                        comment = f"MR GitLab fermée : {mr.get('web_url')}"
                    close_github_pr(github_token, number, comment)
                    pr_open = False
                    new_open = False
            else:
                # Conflit / etat initial incoherent : GitLab prioritaire (source de verite).
                if gl_open == pr_open:
                    new_open = gl_open
                elif gl_open:
                    if pr_merged:
                        close_mr_with_note("PR GitHub déjà fusionnée")
                        new_open = False
                    else:
                        status, updated, _ = gh_api(
                            f"/repos/{GITHUB_REPO}/pulls/{number}", method="PATCH",
                            token=github_token, json_body={"state": "open"})
                        if status != 200:
                            raise RuntimeError(f"GitHub reouverture PR #{number} -> {status}: {updated}")
                        pr_open = True
                        new_open = True
                        log(f"conflit etat PR #{number} -> GitLab MR !{iid} prioritaire (ouverte)")
                else:
                    if gl_state == "merged":
                        commit = (mr.get("merge_commit_sha") or
                                  mr.get("squash_commit_sha") or "n/a")
                        comment = (f"MR GitLab mergée : {mr.get('web_url')}\n"
                                   f"Commit de merge : `{commit}`")
                    else:
                        comment = f"MR GitLab fermée : {mr.get('web_url')}"
                    close_github_pr(github_token, number, comment)
                    pr_open = False
                    new_open = False

            if new_open != meta.get("open"):
                meta["open"] = new_open
            else:
                meta.setdefault("open", new_open)

            mr_open_now = mr_state(mr) == "open"
            if new_open and pr_open and mr_open_now:
                head_sha = (pr.get("head") or {}).get("sha") or ""
                if head_sha and mr_head_sha(mr) != head_sha:
                    meta["head_sha"] = push_pr_branch(github_token, gitlab_token, number)
                    mr_open_now = True
                elif head_sha and meta.get("head_sha") != head_sha:
                    meta["head_sha"] = head_sha
                sync_mr_comments(github_token, gitlab_token, number, iid)

            if meta != orig_meta:
                new_desc = attach_pr_marker(desc, meta)
                status, updated, _ = gl_api(
                    f"{prefix}/merge_requests/{iid}", method="PUT", token=gitlab_token,
                    json_body={"description": new_desc})
                if status != 200:
                    log(f"ATTENTION maj marker MR !{iid} -> {status}: {updated}")
        except Exception as e:
            msg = f"PR #{number}: {e}"
            log("ERREUR " + msg)
            errors.append(msg)

    if errors:
        raise RuntimeError("; ".join(errors))


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("mirror", "release", "issues", "prs"):
        raise SystemExit("usage: github_sync.py {mirror|release|issues|prs}")
    cmd = sys.argv[1]
    try:
        if cmd == "mirror":
            cmd_mirror()
        elif cmd == "release":
            cmd_release()
        elif cmd == "issues":
            cmd_issues()
        else:
            cmd_prs()
    except Exception as e:
        print(f"sync[{REPO_NAME}]: ERREUR: {e}", file=sys.stderr, flush=True)
        raise


if __name__ == "__main__":
    main()
