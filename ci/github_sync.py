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


def git_env_with_github_token(token):
    env = os.environ.copy()
    auth = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    env["GIT_CONFIG_COUNT"] = "1"
    env["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraheader"
    env["GIT_CONFIG_VALUE_0"] = f"AUTHORIZATION: basic {auth}"
    return env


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


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("mirror", "release", "issues"):
        raise SystemExit("usage: github_sync.py {mirror|release|issues}")
    cmd = sys.argv[1]
    try:
        if cmd == "mirror":
            cmd_mirror()
        elif cmd == "release":
            cmd_release()
        else:
            cmd_issues()
    except Exception as e:
        print(f"sync[{REPO_NAME}]: ERREUR: {e}", file=sys.stderr, flush=True)
        raise


if __name__ == "__main__":
    main()
