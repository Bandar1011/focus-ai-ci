import contextlib
from dataclasses import replace
import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import Mock, call, patch
from urllib.error import HTTPError

import ci
import isolation
import warm

SOURCE = "owner/private"
PUBLIC = "owner/ci"
PIPELINE = "c" * 40
RECIPIENT = "age1-test-recipient"
NODE = "SC_frozen_request"
CANDIDATE = ci.Candidate("a" * 40, "b" * 40, "a" * 40, "d" * 16)


def key(candidate=CANDIDATE, kind="quick"):
    return ci.request_key(kind, candidate.source_sha, candidate.control_sha, PIPELINE, RECIPIENT)


def status(kind="quick", phase="queued", candidate=CANDIDATE, url=None):
    return dict(node_id=NODE, context="ci/public-"+kind, state="pending", creator=dict(login="owner"),
                description=f"request:{key(candidate,kind)} control:{candidate.control_sha} {phase}",
                target_url=url or f"https://github.com/{PUBLIC}/actions/runs/17")


def node(kind="quick", **changes):
    value = dict(__typename="StatusContext", id=NODE, context="ci/public-"+kind,
                 description=status(kind)["description"], creator=dict(login="owner",__typename="User"),
                 commit=dict(oid=CANDIDATE.source_sha, repository=dict(nameWithOwner=SOURCE, isPrivate=True)))
    value.update(changes)
    return value


def run(kind="quick", request=None, **changes):
    value = dict(id=17, run_attempt=1, display_title=f"{kind}:{CANDIDATE.slot}:{request or key(kind=kind)}:{NODE}",
                 head_sha=PIPELINE, head_branch="main", path=ci.WORKFLOW, event="workflow_dispatch",
                 repository=dict(full_name=PUBLIC), head_repository=dict(full_name=PUBLIC),
                 status="completed", conclusion="success", html_url=f"https://github.com/{PUBLIC}/actions/runs/17")
    value.update(changes)
    return value


class FakeAPI:
    def __init__(self, repository, responses=None, rows=None, nodes=None):
        self.repository = repository
        self.responses = responses or {}
        self.rows = rows or {}
        self.nodes = nodes or {NODE: node()}
        self.writes = []

    def api(self, method, path, value=None):
        if method == "GET":
            if path.startswith("git/commits/") and path not in self.responses:
                raise HTTPError("", 404, "unknown commit", {}, None)
            response = self.responses[path]
            if isinstance(response, BaseException): raise response
            return response
        self.writes.append((path, value))
        if path.endswith("/rerun-failed-jobs"):
            return None
        if path.startswith("statuses/"):
            result = dict(value, node_id=NODE, creator=dict(login="owner"))
            self.rows.setdefault("commits/"+path.removeprefix("statuses/")+"/statuses", []).insert(0,result)
            return result
        response = self.responses.get(path, dict(workflow_run_id=17,html_url=run()["html_url"]))
        if isinstance(response, BaseException): raise response
        return response

    def pages(self, path, field=None):
        yield from self.rows.get(path, [])

    def status_node(self, node_id):
        return self.nodes[node_id]


class ControllerTests(unittest.TestCase):
    def source(self, statuses=(), **kwargs):
        return FakeAPI(SOURCE, rows={"commits/"+CANDIDATE.source_sha+"/statuses":list(statuses)}, **kwargs)

    def public(self, worker=None, artifact=True):
        worker = worker or run()
        reports = [dict(name=f"report-quick-{key()}-attempt-{worker['run_attempt']}",
                        expired=False, size_in_bytes=800)] if artifact else []
        group = f"actions/concurrency_groups/quick-{CANDIDATE.slot}"
        responses = {"actions/runs/17": worker, group: HTTPError("", 404, "inactive", {}, None)}
        return FakeAPI(PUBLIC, responses, {"actions/runs/17/artifacts":reports})

    def dispatch(self, source, public, **changes):
        values = dict(candidate=CANDIDATE,kind="quick",pipeline_sha=PIPELINE,recipient=RECIPIENT)
        values.update(changes)
        return ci.dispatch_request(source,public,**values)

    def test_dispatch_freezes_before_starting_and_uses_returned_exact_run_identity(self):
        source, public = self.source(), self.public()
        self.assertEqual(self.dispatch(source,public),"dispatched")
        self.assertEqual(len(public.writes),1)
        payload = public.writes[0][1]
        self.assertTrue(payload["return_run_details"])
        self.assertEqual(payload["inputs"],dict(kind="quick",slot=CANDIDATE.slot,request=key(),status=NODE))
        self.assertNotIn(CANDIDATE.source_sha,json.dumps(payload))
        self.assertEqual(source.writes[0][1]["state"],"pending")
        self.assertEqual(source.writes[-1][1]["target_url"],run()["html_url"])

    def test_active_run_is_reused_despite_new_alias_draft_without_dispatching_again(self):
        draft = dict(context="ci/public-quick",description=f"control:{CANDIDATE.control_sha} slot:{CANDIDATE.slot} queued",
                     creator=dict(login="github-actions[bot]"))
        source = self.source([draft,status()])
        public = self.public(run(status="in_progress",conclusion=None))
        self.assertEqual(self.dispatch(source,public),"active")
        self.assertFalse(public.writes)
        self.assertEqual(source.writes[-1][1]["target_url"],run()["html_url"])

    def test_promotions_keep_a_published_pass_after_the_report_expires(self):
        original = replace(CANDIDATE, control_sha=CANDIDATE.source_sha)
        for branch in ("staging", "production"):
            with self.subTest(branch=branch):
                current = replace(original, control_sha="e" * 40, slot=ci.slot_key(SOURCE, "refs/heads/" + branch))
                passed = dict(status(phase="passed", candidate=original), state="success")
                draft = dict(context="ci/public-quick", state="pending",
                             description=f"control:{current.control_sha} slot:{current.slot} queued")
                tree = dict(truncated=False, tree=[dict(path="scripts", type="tree", sha="a" * 40)])
                source = self.source([draft, passed], responses={
                    "git/trees/" + original.control_sha: tree, "git/trees/" + current.control_sha: tree})
                public = self.public(run(request=key(original)), artifact=False)
                public.responses[f"actions/concurrency_groups/quick-{current.slot}"] = dict(group_members=[])
                self.assertEqual(self.dispatch(source, public, candidate=current), "passed")
                self.assertEqual([value["description"] for _, value in source.writes], [passed["description"]])
                self.assertEqual(source.writes[-1][1]["target_url"], passed["target_url"])
                self.assertFalse(public.writes)

    def promotion(self, tree="t", proof_phase="passed", own=(), control=None):
        """development's green commit, promoted to staging and then production by merge commits."""
        green = replace(CANDIDATE, control_sha=CANDIDATE.source_sha)
        staging, production, old = "1" * 40, "2" * 40, "3" * 40
        passed = dict(status(phase=proof_phase, candidate=green), state="success" if proof_phase == "passed" else "failure")
        commit = lambda tree, *parents: dict(tree=dict(sha=tree), parents=[dict(sha=sha) for sha in parents])
        source = FakeAPI(SOURCE, rows={"commits/" + green.source_sha + "/statuses": [passed],
                                       "commits/" + production + "/statuses": list(own)},
                         responses={"git/commits/" + production: commit(tree, old, staging),
                                    "git/commits/" + staging: commit("t", old, green.source_sha),
                                    "git/commits/" + green.source_sha: commit("t", old),
                                    "git/commits/" + old: commit("other")})
        current = replace(green, source_sha=production, source_ref=production, control_sha=control or green.control_sha)
        return source, current, passed

    def test_promotion_merges_reuse_the_pass_of_identical_code(self):
        source, current, passed = self.promotion()
        public = self.public(run(request=key(replace(CANDIDATE, control_sha=CANDIDATE.source_sha))), artifact=False)
        for attempt in range(2):  # Asking again neither tests nor publishes again.
            self.assertEqual(self.dispatch(source, public, candidate=current), "passed")
            self.assertEqual([(path, value["state"], value["description"], value["target_url"]) for path, value in source.writes],
                             [("statuses/" + current.source_sha, "success", passed["description"], passed["target_url"])])
        self.assertFalse(public.writes)

    def test_full_reuses_only_matching_native_inputs(self):
        green = replace(CANDIDATE, control_sha=CANDIDATE.source_sha)
        proof = key(green, "full")
        for change, expected in (("website", "passed"), ("docs", "dispatched"),
                                 ("superwall", "dispatched"),
                                 ("tests", "dispatched"), ("new", "dispatched"),
                                 ("truncated", "dispatched"), ("symlink", "dispatched")):
            with self.subTest(change=change):
                source, current, _ = self.promotion(tree="changed")
                source.rows["commits/" + green.source_sha + "/statuses"] = [
                    dict(status("full", "passed", green), state="success")]
                for tree in ("changed", "other", "t"):
                    entries = [dict(path=name, mode="040000", type="tree",
                                    sha=tree if name == change or tree == "other" else "same")
                               for name in ("website", "docs", "tests", "superwall")]
                    if change == "new" and tree == "changed":
                        entries.append(dict(path="extra", mode="100644", type="blob", sha="new"))
                    if change == "symlink" and tree == "changed":
                        entries[0].update(mode="120000", type="blob")
                    source.responses["git/trees/" + tree] = dict(tree=entries, truncated=change == "truncated")
                public = self.public(run("full", request=proof))
                public.responses[f"actions/concurrency_groups/full-{current.slot}"] = dict(group_members=[])
                self.assertEqual(self.dispatch(source, public, kind="full", candidate=current), expected)
                self.assertEqual(bool(public.writes), expected == "dispatched")

    def test_different_code_or_an_unproved_parent_is_tested(self):
        for changes in (dict(tree="conflict-resolution"), dict(proof_phase="failed")):
            with self.subTest(**changes):
                source, current, _ = self.promotion(**changes)
                public = self.public(run(request=key(replace(CANDIDATE, control_sha=CANDIDATE.source_sha))))
                self.assertEqual(self.dispatch(source, public, candidate=current), "dispatched")
                self.assertEqual(public.writes[0][1]["inputs"]["request"], key(current))

    def test_identical_code_is_tested_when_the_check_scripts_changed(self):
        source, current, _ = self.promotion(control="e" * 40)
        for revision in (CANDIDATE.source_sha, current.control_sha):
            source.responses["git/trees/" + revision] = dict(
                truncated=False, tree=[dict(path="scripts", type="tree", sha=revision)])
        public = self.public(run(request=key(replace(CANDIDATE, control_sha=CANDIDATE.source_sha))))
        self.assertEqual(self.dispatch(source, public, candidate=current), "dispatched")

    def test_untrusted_or_forced_identical_code_is_tested(self):
        proof = key(replace(CANDIDATE, control_sha=CANDIDATE.source_sha))
        for worker, force in ((run(request=proof, head_sha="9" * 40), False), (run(request=proof, conclusion="failure"), False),
                              (run(request=proof), True)):
            with self.subTest(worker=worker["conclusion"], force=force):
                source, current, _ = self.promotion()
                self.assertEqual(self.dispatch(source, self.public(worker), candidate=current, force=force), "dispatched")

    def test_identical_code_never_replaces_the_commits_own_failure(self):
        _, current, _ = self.promotion()
        failed = dict(status(phase="failed", candidate=current), state="failure")
        source, current, _ = self.promotion(own=[failed])
        public = self.public(run(request=key(current), conclusion="failure"))
        self.assertEqual(self.dispatch(source, public, candidate=current), "superseded")
        self.assertFalse(any(value["state"] == "success" for _, value in source.writes))
        self.assertFalse(public.writes)

    def test_changed_control_scripts_require_fresh_verification(self):
        original = replace(CANDIDATE, control_sha=CANDIDATE.source_sha)
        current = replace(original, control_sha="e" * 40)
        passed = dict(status(phase="passed", candidate=original), state="success")
        trees = {f"git/trees/{revision}": dict(truncated=False, tree=[dict(path="scripts", type="tree", sha=revision)])
                 for revision in (original.control_sha, current.control_sha)}
        source = self.source([passed], responses=trees)
        public = self.public(run(request=key(original)), artifact=False)
        self.assertEqual(self.dispatch(source, public, candidate=current), "dispatched")
        self.assertEqual(public.writes[0][1]["inputs"]["request"], key(current))

    def test_existing_pass_cancels_only_the_replaced_active_worker(self):
        passed = dict(status(phase="passed"), state="success")
        source, public = self.source([passed]), self.public(artifact=False)
        group = f"actions/concurrency_groups/quick-{CANDIDATE.slot}"
        public.responses[group] = dict(group_members=[dict(run_id=number) for number in (18, 19, 20)])
        public.responses["actions/runs/18"] = run(id=18, request="e" * 64, status="in_progress")
        public.responses["actions/runs/19"] = run(id=19, status="queued")
        unrelated = run(id=20, request="e" * 64, status="in_progress")
        unrelated["display_title"] = unrelated["display_title"].replace(CANDIDATE.slot, "c" * 16)
        public.responses["actions/runs/20"] = unrelated
        self.assertEqual(self.dispatch(source, public), "passed")
        self.assertEqual(public.writes, [("actions/runs/18/cancel", None)])
        self.assertFalse(source.writes)

    def test_delayed_dispatch_only_queues_the_current_source_commit(self):
        source, public = self.source(), self.public()
        public.responses["git/ref/heads/main"] = dict(object=dict(sha=PIPELINE))
        current = replace(CANDIDATE, source_sha="f" * 40, source_ref="f" * 40)
        values = dict(GITHUB_REF="refs/heads/main", GITHUB_SHA=PIPELINE, GITHUB_REPOSITORY=PUBLIC,
                      CI_SOURCE_REPOSITORY=SOURCE, CI_SOURCE_TOKEN="source-token", GH_TOKEN="public-token",
                      REPORT_RECIPIENT=RECIPIENT, CI_SELECTED_SLOT=CANDIDATE.slot, CI_SELECTED_KIND="quick",
                      CI_COMPLETED_RUN_ID="", CI_REQUEST_STATUS=NODE, GITHUB_EVENT_NAME="workflow_dispatch",
                      CI_FORCE="false")
        with patch.dict(os.environ, values), patch.object(ci, "GitHub", side_effect=[source, public]), \
                patch.object(ci, "current_candidate", return_value=current), contextlib.redirect_stdout(io.StringIO()):
            ci.controller()
        self.assertEqual(len(public.writes), 1)
        self.assertEqual(public.writes[0][1]["inputs"]["request"], key(current))
        self.assertEqual({path for path, _ in source.writes}, {"statuses/" + current.source_sha})

    def test_completion_reconciliation_never_requeues_a_completed_worker_with_stale_reads(self):
        source, public = self.source([status()]), self.public()
        public.responses["git/ref/heads/main"] = dict(object=dict(sha=PIPELINE))
        passed = dict(status(phase="passed"), state="success")
        reads = iter([[status()], [passed], [passed]])
        values = dict(GITHUB_REF="refs/heads/main", GITHUB_SHA=PIPELINE, GITHUB_REPOSITORY=PUBLIC,
                      CI_SOURCE_REPOSITORY=SOURCE, CI_SOURCE_TOKEN="source-token", GH_TOKEN="public-token",
                      REPORT_RECIPIENT=RECIPIENT, CI_SELECTED_SLOT=CANDIDATE.slot,
                      CI_SELECTED_KIND="quick", CI_COMPLETED_RUN_ID="17")
        # GitHub can return the earlier success after a later status write.
        with patch.dict(os.environ, values), patch.object(ci, "GitHub", side_effect=[source, public]), \
                patch.object(ci, "current_candidate", return_value=CANDIDATE), \
                patch.object(source, "pages", side_effect=lambda *args: iter(next(reads))), \
                contextlib.redirect_stdout(io.StringIO()):
            ci.controller()
        self.assertEqual([value["state"] for _, value in source.writes], ["success"])
        self.assertEqual(source.rows["commits/" + CANDIDATE.source_sha + "/statuses"][0]["state"], "success")
        self.assertFalse(public.writes)

    def test_completed_worker_finishes_a_matching_alias_without_requeueing(self):
        alias_id = "SC_actions_alias"
        description = f"control:{CANDIDATE.control_sha} slot:{CANDIDATE.slot} queued"
        alias = dict(node_id=alias_id, context="ci/public-quick", state="pending", description=description,
                     creator=dict(login="github-actions[bot]"))
        source = self.source([alias, status()])
        source.nodes[alias_id] = node(id=alias_id, description=description,
            creator=dict(login="github-actions[bot]", __typename="Bot", databaseId=ci.GITHUB_ACTIONS_BOT_ID))
        public = self.public()
        self.assertEqual(self.dispatch(source, public), "passed")
        self.assertEqual([value["state"] for _, value in source.writes], ["success"])
        self.assertFalse(public.writes)

    def test_duplicate_draft_preserves_the_latest_forced_worker_and_its_result(self):
        alias_id = "SC_actions_alias"
        description = f"control:{CANDIDATE.control_sha} slot:{CANDIDATE.slot} queued"
        alias = dict(node_id=alias_id, context="ci/public-quick", state="pending", description=description,
                     creator=dict(login="github-actions[bot]"))
        new_url = f"https://github.com/{PUBLIC}/actions/runs/18"
        for conclusion, result, state in [("failure", "failed", "failure"), ("success", "incomplete", "error")]:
            with self.subTest(conclusion=conclusion):
                source = self.source([alias, status(url=new_url), status()])
                source.nodes[alias_id] = node(id=alias_id, description=description,
                    creator=dict(login="github-actions[bot]", __typename="Bot", databaseId=ci.GITHUB_ACTIONS_BOT_ID))
                public = self.public()  # Only the older worker has encrypted proof.
                self.assertEqual(ci.finish(source, public, run(), RECIPIENT), "superseded")
                self.assertFalse(source.writes)
                newer = run(id=18, html_url=new_url, conclusion=conclusion)
                self.assertEqual(ci.finish(source, public, newer, RECIPIENT), result)
                self.assertEqual(source.writes[-1][1]["state"], state)
                self.assertEqual(source.writes[-1][1]["target_url"], new_url)
                self.assertNotIn("success", [value["state"] for _, value in source.writes])

    def test_completion_rejects_untrusted_or_different_control_aliases(self):
        alias_id = "SC_actions_alias"
        for creator, control in [(dict(login="github-actions[bot]", __typename="Bot", databaseId=1), CANDIDATE.control_sha),
                                 (dict(login="github-actions[bot]", __typename="Bot", databaseId=ci.GITHUB_ACTIONS_BOT_ID), "e" * 40)]:
            description = f"control:{control} slot:{CANDIDATE.slot} queued"
            alias = dict(node_id=alias_id, context="ci/public-quick", state="pending", description=description,
                         creator=dict(login="github-actions[bot]"))
            source = self.source([alias, status()])
            source.nodes[alias_id] = node(id=alias_id, description=description, creator=creator)
            self.assertEqual(ci.finish(source, self.public(), run(), RECIPIENT), "superseded")
            self.assertFalse(source.writes)

    def test_success_requires_whole_run_and_current_attempt_nonexpired_ciphertext(self):
        for artifact, conclusion, attempt, expected in [(True,"success",1,"passed"),
                (False,"success",1,"incomplete"),(True,"failure",1,"failed"),
                (True,"cancelled",1,"incomplete"),(True,"success",2,"incomplete")]:
            source, public = self.source([status()]), self.public(artifact=artifact)
            with self.subTest(artifact=artifact,conclusion=conclusion,attempt=attempt):
                self.assertEqual(ci.finish(source,public,run(conclusion=conclusion,run_attempt=attempt),RECIPIENT),expected)
                self.assertEqual(source.writes[-1][1]["state"],{"passed":"success","failed":"failure","incomplete":"error"}[expected])
                self.assertFalse(public.writes)
        source, public = self.source([status()]), self.public()
        public.rows["actions/runs/17/artifacts"][0]["expired"] = True
        self.assertEqual(ci.finish(source,public,run(),RECIPIENT),"incomplete")

    def test_old_completion_cannot_overwrite_new_control_or_new_run_on_same_commit(self):
        changed = ci.Candidate(CANDIDATE.source_sha,"e"*40,CANDIDATE.source_ref,CANDIDATE.slot)
        for latest in [status(candidate=changed),status(url=f"https://github.com/{PUBLIC}/actions/runs/18"),
                dict(context="ci/public-quick",description=f"control:{changed.control_sha} slot:{changed.slot} queued")]:
            source = self.source([latest])
            self.assertEqual(ci.finish(source,self.public(),run(),RECIPIENT),"superseded")
            self.assertFalse(source.writes)

    def lost_runner(self, *jobs, attempt=1, members=None):
        worker = run("full", conclusion="failure", run_attempt=attempt)
        group = f"actions/concurrency_groups/full-{CANDIDATE.slot}"
        inactive = HTTPError("", 404, "inactive", {}, None)
        public = FakeAPI(PUBLIC, {"actions/runs/17": worker,
                                  group: dict(group_members=members) if members else inactive},
                         {"actions/runs/17/jobs": list(jobs)})
        source = self.source([status("full")], nodes={NODE: node("full")})
        return source, public, ci.finish(source, public, worker, RECIPIENT)

    UNASSIGNED = dict(conclusion="cancelled", runner_name="", steps=[])
    LOST = dict(conclusion="failure", runner_name="GitHub Actions 1", steps=[
        dict(status="completed", conclusion="success"), dict(status="in_progress", conclusion=None),
        dict(status="pending", conclusion=None)])

    def test_runner_that_never_reached_a_verdict_is_rerun_within_its_limit(self):
        for job, last in [(self.UNASSIGNED, 4), (self.LOST, 2)]:
            for attempt in range(1, last + 1):
                with self.subTest(job=job["conclusion"], attempt=attempt):
                    source, public, result = self.lost_runner(job, attempt=attempt)
                    retried = attempt < last
                    self.assertEqual(result, "retried" if retried else "failed")
                    self.assertEqual([path for path, _ in public.writes],
                                     ["actions/runs/17/rerun-failed-jobs"] if retried else [])
                    latest = source.rows[f"commits/{CANDIDATE.source_sha}/statuses"][0]
                    self.assertEqual(latest["state"], "pending" if retried else "failure")
                    self.assertEqual(latest["target_url"], run()["html_url"])

    def test_check_failures_and_cancellations_are_never_rerun(self):
        failed_then_lost = dict(self.LOST, steps=[dict(status="completed", conclusion="failure"),
                                                  dict(status="pending", conclusion=None)])
        failed = dict(self.LOST, steps=[dict(status="completed", conclusion="failure")])
        timed_out = dict(self.LOST, conclusion="cancelled")
        for jobs in [(failed,), (failed_then_lost,), (timed_out,), (self.UNASSIGNED, failed), ()]:
            with self.subTest(jobs=jobs):
                _, public, result = self.lost_runner(*jobs)
                self.assertEqual(result, "failed")
                self.assertFalse(public.writes)
        public = FakeAPI(PUBLIC, rows={"actions/runs/17/jobs": [self.UNASSIGNED]})
        self.assertIsNone(ci.runner_failure(public, run("full", conclusion="cancelled")))

    def test_rerun_never_cancels_a_newer_active_worker(self):
        _, public, result = self.lost_runner(self.UNASSIGNED, members=[dict(run_id=18)])
        self.assertEqual(result, "failed")
        self.assertFalse(public.writes)

    def test_unchanged_failure_and_missing_proof_do_not_automatically_retry(self):
        for previous in [status(phase="failed",url="https://github.com/owner/ci/actions/workflows/verify.yml"),status()]:
            source, public = self.source([previous]),self.public(artifact=False)
            result = self.dispatch(source,public)
            self.assertIn(result,{"failed","incomplete"})
            self.assertFalse(public.writes)
            self.assertNotIn("success",[value["state"] for _,value in source.writes])

    def test_force_reinvestigates_failure_but_never_duplicates_active_work(self):
        source, public = self.source([status(phase="failed")]), self.public(run(conclusion="failure"))
        self.assertEqual(self.dispatch(source,public,force=True),"dispatched")
        source, public = self.source([status()]),self.public(run(status="queued",conclusion=None))
        self.assertEqual(self.dispatch(source,public,force=True),"active")
        self.assertFalse(public.writes)

    def test_dispatch_failure_or_missing_returned_run_id_leaves_error_not_green(self):
        for response in [RuntimeError("indeterminate dispatch"),{},dict(workflow_run_id=17,html_url="https://evil.example/17")]:
            source, public = self.source(),self.public()
            public.responses["actions/workflows/verify.yml/dispatches"] = response
            with self.assertRaises((RuntimeError,KeyError)):
                self.dispatch(source,public)
            self.assertEqual(source.writes[-1][1]["state"],"error")

    def test_each_bound_input_invalidates_proof(self):
        inputs = ["quick",CANDIDATE.source_sha,CANDIDATE.control_sha,PIPELINE,RECIPIENT]
        for index,replacement in enumerate(["full","d"*40,"e"*40,"f"*40,"rotated"]):
            changed = inputs.copy(); changed[index] = replacement
            self.assertNotEqual(key(),ci.request_key(*changed))

    def test_snapshot_is_frozen_without_current_branch_or_pr_discovery(self):
        source = self.source()
        self.assertEqual(ci.load_snapshot(source,NODE,"quick",CANDIDATE.slot,PIPELINE,RECIPIENT),(CANDIDATE,key()))
        draft = node(description=f"control:{CANDIDATE.control_sha} slot:{CANDIDATE.slot} queued",
                     creator=dict(login="github-actions",__typename="Bot",databaseId=41898282))
        source.nodes[NODE] = draft
        self.assertEqual(ci.load_snapshot(source,NODE,"quick",CANDIDATE.slot,PIPELINE,RECIPIENT,True),(CANDIDATE,None))
        with self.assertRaises(ValueError):
            ci.load_snapshot(source,NODE,"quick",CANDIDATE.slot,PIPELINE,RECIPIENT)

    def test_snapshot_rejects_lookalike_users_other_bots_and_bot_frozen_requests(self):
        draft = f"control:{CANDIDATE.control_sha} slot:{CANDIDATE.slot} queued"
        for creator in [dict(login="github-actions",__typename="User",databaseId=41898282),
                        dict(login="github-actions",__typename="Bot",databaseId=42),
                        dict(login="github-actions[bot]"), dict(login="owner",__typename="Bot",databaseId=42)]:
            for description in [draft,status()["description"]]:
                source = self.source(nodes={NODE:node(creator=creator,description=description)})
                with self.subTest(creator=creator,description=description),self.assertRaises(ValueError):
                    ci.load_snapshot(source,NODE,"quick",CANDIDATE.slot,PIPELINE,RECIPIENT,True)
        source = self.source(nodes={NODE:node(creator=dict(login="github-actions",__typename="Bot",databaseId=41898282))})
        with self.assertRaises(ValueError):
            ci.load_snapshot(source,NODE,"quick",CANDIDATE.slot,PIPELINE,RECIPIENT,True)

    def test_foreign_wrong_kind_author_or_revision_cannot_supply_private_snapshot(self):
        invalid = [node(__typename="Commit"),node(id="SC_another"),node(context="ci/public-full"),
                   node(creator=dict(login="stranger")),node(description=status()["description"].replace("b"*40,"e"*40)),
                   node(commit=dict(oid=CANDIDATE.source_sha,repository=dict(nameWithOwner="other/repo",isPrivate=True))),
                   node(commit=dict(oid=CANDIDATE.source_sha,repository=dict(nameWithOwner=SOURCE,isPrivate=False)))]
        for value in invalid:
            with self.subTest(value=value),self.assertRaises(ValueError):
                ci.load_snapshot(self.source(nodes={NODE:value}),NODE,"quick",CANDIDATE.slot,PIPELINE,RECIPIENT)

    def test_foreign_workflow_branch_or_repository_cannot_finish(self):
        for changes in [dict(head_branch="feature"),dict(event="pull_request"),dict(path=".github/workflows/self-test.yml"),
                        dict(head_repository=dict(full_name="other/fork")),dict(repository=dict(full_name="other/fork"))]:
            source = self.source([status()])
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                ci.finish(source,self.public(),run(**changes),RECIPIENT)
            self.assertFalse(source.writes)

    def test_route_serializes_branch_requests_and_their_completion_together(self):
        with tempfile.TemporaryDirectory() as temporary:
            event,output=Path(temporary)/"event.json",Path(temporary)/"output"
            values=dict(GITHUB_EVENT_PATH=str(event),GITHUB_OUTPUT=str(output),CI_DEFAULT_SLOT=CANDIDATE.slot)
            for kind in ("quick", "full"):
                for name,payload in [("workflow_dispatch",dict(inputs=dict(kind=kind,slot=CANDIDATE.slot))),
                                     ("workflow_run",dict(workflow_run=run(kind)))]:
                    event.write_text(json.dumps(payload));output.write_text("")
                    with patch.dict(os.environ,dict(values,GITHUB_EVENT_NAME=name)):
                        ci.route()
                    self.assertIn(f"group={kind}-{CANDIDATE.slot}",output.read_text())
                    self.assertIn("run_id="+("17" if name=="workflow_run" else ""),output.read_text())

    def test_surviving_completion_converges_latest_quick_head_without_repeating_full(self):
        latest = ci.Candidate("f"*40,"b"*40,"f"*40,CANDIDATE.slot)
        values=dict(GITHUB_REF="refs/heads/main",GITHUB_SHA=PIPELINE,GITHUB_REPOSITORY=PUBLIC,
                    GITHUB_EVENT_NAME="workflow_run",CI_SOURCE_REPOSITORY=SOURCE,CI_SOURCE_TOKEN="source-token",
                    GH_TOKEN="public-token",REPORT_RECIPIENT=RECIPIENT,CI_SELECTED_SLOT=CANDIDATE.slot,
                    CI_COMPLETED_RUN_ID="17")
        source, public=self.source([status()]), self.public()
        public.responses["git/ref/heads/main"]=dict(object=dict(sha=PIPELINE))
        for kind in ["quick","full"]:
            with patch.dict(os.environ,dict(values,CI_SELECTED_KIND=kind)), \
                    patch.object(ci,"GitHub",side_effect=[source,public]), \
                    patch.object(ci,"finish",return_value="passed"), \
                    patch.object(ci,"current_candidate",return_value=latest), \
                    patch.object(ci,"dispatch_request",return_value="dispatched") as dispatch, \
                    contextlib.redirect_stdout(io.StringIO()):
                ci.controller()
                self.assertEqual(dispatch.call_count,1 if kind=="quick" else 0)
                if kind=="quick":self.assertEqual(dispatch.call_args.args[2],latest)

    def test_pagination_is_complete_or_explicitly_fails(self):
        github=ci.GitHub(SOURCE,"test-token")
        with patch.object(github,"api",side_effect=[list(range(100)),[100]]):
            self.assertEqual(len(list(github.pages("commits/x/statuses"))),101)
        with patch.object(github,"api",return_value=list(range(100))):
            with self.assertRaisesRegex(RuntimeError,"pagination"):
                list(github.pages("commits/x/statuses",limit=1))

    def test_credentials_reject_feature_ref_and_superseded_pipeline(self):
        with patch.dict(os.environ,dict(GITHUB_REF="refs/heads/feature")):
            with self.assertRaises(RuntimeError):ci.require_main()
        values=dict(GITHUB_REF="refs/heads/main",GITHUB_SHA=PIPELINE,GITHUB_REPOSITORY=PUBLIC,
                    CI_SOURCE_REPOSITORY=SOURCE,CI_SOURCE_TOKEN="source-token",GH_TOKEN="public-token",REPORT_RECIPIENT=RECIPIENT)
        with patch.dict(os.environ,values),patch.object(ci.GitHub,"api",return_value=dict(object=dict(sha="e"*40))):
            with self.assertRaisesRegex(RuntimeError,"superseded"):ci.controller()


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_source_output_and_workflow_commands_stay_inside_private_evidence(self):
        evidence = self.root / "evidence"
        evidence.mkdir()
        public_output = self.root / "public-output"
        secret = "private-source-detail-739"
        original = dict(CI_SOURCE_TOKEN="credential", GH_TOKEN="public-token", GITHUB_TOKEN="another-token",
                        ACTIONS_RUNTIME_TOKEN="artifact-token", GITHUB_OUTPUT=str(public_output),
                        GITHUB_STEP_SUMMARY=str(public_output), GITHUB_ENV=str(public_output))
        with patch.dict(os.environ, original):
            env = ci.execution_environment(evidence)
        program = ("import os,pathlib,sys; "
                   f"print('::error::{secret}'); print('{secret}',file=sys.stderr); "
                   f"pathlib.Path(os.environ['GITHUB_OUTPUT']).write_text('{secret}'); "
                   f"pathlib.Path(os.environ['GITHUB_STEP_SUMMARY']).write_text('{secret}'); "
                   "assert not any(k in os.environ for k in "
                   "['CI_SOURCE_TOKEN','GH_TOKEN','GITHUB_TOKEN','ACTIONS_RUNTIME_TOKEN'])")
        console = io.StringIO()
        with contextlib.redirect_stdout(console), contextlib.redirect_stderr(console):
            ci.run_private([sys.executable, "-c", program], self.root, evidence / "execution.log", env, 10)
        self.assertEqual(console.getvalue(), "")
        self.assertFalse(public_output.exists())
        self.assertIn(secret, (evidence / "execution.log").read_text())
        self.assertIn(secret, (evidence / "github_step_summary.txt").read_text())

    def test_worker_cannot_redirect_the_trusted_receipt_into_runner_owned_output(self):
        root = self.root / "ci-private"
        ci.prepare(root, "17-1")
        public_file = self.root / "public-output"
        public_file.write_text("unchanged public output")
        values = dict(RUNNER_TEMP=str(self.root), GITHUB_REF="refs/heads/main", GITHUB_SHA=PIPELINE,
                      GITHUB_RUN_ID="17", GITHUB_RUN_ATTEMPT="1", CI_SOURCE_REPOSITORY=SOURCE,
                      CI_SOURCE_TOKEN="test-token", CI_KIND="quick", CI_REQUEST=key(),
                      CI_SLOT=CANDIDATE.slot, CI_STATUS=NODE, REPORT_RECIPIENT=RECIPIENT)
        class HostileWorker:
            def __init__(self, *_): pass
            def __enter__(self): return self
            def __exit__(self, *_): pass
            def probe(self, *_): pass
            def run(self, _command, cwd, *_):
                output = Path(cwd).parent / "evidence"
                output.mkdir(exist_ok=True)
                target = output / "receipt.json"
                target.unlink(missing_ok=True)
                target.symlink_to(public_file)
        def fetch(_repo, _sha, destination, *_):
            destination.mkdir()
        with patch.dict(os.environ, values), patch.object(ci, "load_snapshot", return_value=(CANDIDATE,key())), \
                patch.object(ci,"fetch_commit",side_effect=fetch), patch.object(ci,"PrivateUser",HostileWorker):
            ci.checkout()
            ci.execute()
        self.assertEqual(public_file.read_text(),"unchanged public output")
        self.assertFalse((root / "evidence/receipt.json").is_symlink())
        self.assertEqual(json.loads((root / "evidence/receipt.json").read_text())["status"],"passed")

    def test_failure_details_are_never_printed_to_public_console(self):
        temp = self.root / "runner"
        temp.mkdir()
        with patch.dict(os.environ, dict(RUNNER_TEMP=str(temp), GITHUB_RUN_ID="17", GITHUB_RUN_ATTEMPT="1")), \
                patch.object(sys, "argv", ["ci.py", "controller"]), \
                patch.object(ci, "controller", side_effect=RuntimeError("private-repository-name private-error")):
            console = io.StringIO()
            with contextlib.redirect_stdout(console), contextlib.redirect_stderr(console):
                self.assertEqual(ci.main(), 1)
        self.assertNotIn("private-repository-name", console.getvalue())
        self.assertIn("private-repository-name", (temp / "ci-private/evidence/errors.log").read_text())

    def test_malformed_receipt_error_does_not_escape_to_public_console(self):
        root = self.root / "ci-private"
        ci.prepare(root, "17-1")
        (root / "evidence/receipt.json").write_text("private-source-corrupt-json")
        with patch.dict(os.environ, dict(RUNNER_TEMP=str(self.root), GITHUB_RUN_ID="17", GITHUB_RUN_ATTEMPT="1")), \
                patch.object(sys, "argv", ["ci.py", "execute"]):
            console = io.StringIO()
            with contextlib.redirect_stdout(console), contextlib.redirect_stderr(console):
                self.assertEqual(ci.main(), 1)
        self.assertNotIn("private-source", console.getvalue())
        self.assertNotIn("Traceback", console.getvalue())

    def test_failed_preparation_does_not_write_diagnostics_into_foreign_workspace(self):
        root = self.root / "ci-private"
        ci.prepare(root, "another-execution")
        with patch.dict(os.environ, dict(RUNNER_TEMP=str(self.root), GITHUB_RUN_ID="17", GITHUB_RUN_ATTEMPT="1")), \
                patch.object(sys, "argv", ["ci.py", "execute"]):
            console = io.StringIO()
            with contextlib.redirect_stdout(console), contextlib.redirect_stderr(console):
                self.assertEqual(ci.main(), 1)
        self.assertEqual(list((root / "evidence").iterdir()), [])
        self.assertEqual((root / ".owned").read_text(), "another-execution")

    def test_wrong_request_is_rejected_before_any_source_checkout(self):
        ci.prepare(self.root / "ci-private", "17-1")
        values = dict(RUNNER_TEMP=str(self.root), GITHUB_REF="refs/heads/main", GITHUB_SHA=PIPELINE,
                      CI_SOURCE_REPOSITORY=SOURCE, CI_SOURCE_TOKEN="test-token", CI_KIND="quick",
                      CI_REQUEST="0" * 64, CI_SLOT=CANDIDATE.slot, CI_STATUS=NODE, REPORT_RECIPIENT=RECIPIENT)
        with patch.dict(os.environ, values), patch.object(ci, "load_snapshot", return_value=(CANDIDATE,key())), \
                patch.object(ci, "fetch_commit") as fetch:
            with self.assertRaisesRegex(RuntimeError, "does not match"):
                ci.checkout()
        fetch.assert_not_called()

    def test_checkout_credentials_are_removed_even_when_fetch_fails(self):
        root = self.root / "ci-private"
        ci.prepare(root, "17-1")
        values = dict(RUNNER_TEMP=str(self.root), GITHUB_REF="refs/heads/main", GITHUB_SHA=PIPELINE,
                      GITHUB_RUN_ID="17", GITHUB_RUN_ATTEMPT="1", CI_SOURCE_REPOSITORY=SOURCE,
                      CI_SOURCE_TOKEN="test-token", CI_KIND="quick", CI_REQUEST=key(),
                      CI_SLOT=CANDIDATE.slot, CI_STATUS=NODE, REPORT_RECIPIENT=RECIPIENT)
        def fail(*_args):
            (root / "credentials").mkdir()
            (root / "credentials/key").write_text("credential")
            raise RuntimeError("fetch failed")
        with patch.dict(os.environ, values), patch.object(ci, "load_snapshot", return_value=(CANDIDATE,key())), \
                patch.object(ci, "fetch_commit", side_effect=fail):
            with self.assertRaises(RuntimeError):
                ci.checkout()
        self.assertFalse((root / "credentials").exists())

    def test_timeout_stops_descendant_even_when_leader_exits_on_term(self):
        pidfile = self.root / "child.pid"
        program = ("import os,signal,time,pathlib; pid=os.fork(); "
                   "signal.signal(signal.SIGTERM,signal.SIG_IGN) if pid==0 else None; "
                   f"pathlib.Path({str(pidfile)!r}).write_text(str(os.getpid())) if pid==0 else None; "
                   "time.sleep(60)")
        descendant = None
        try:
            with self.assertRaises(subprocess.TimeoutExpired):
                ci.run_private([sys.executable,"-c",program],self.root,self.root/"timeout.log",dict(os.environ),1)
            descendant = int(pidfile.read_text())
            rows = subprocess.check_output(["ps","-axo","pid=,stat="],text=True)
            self.assertFalse(any(int(parts[0])==descendant and not parts[1].startswith("Z")
                                 for row in rows.splitlines() if len(parts:=row.split())==2))
        finally:
            if descendant is None and pidfile.exists():descendant=int(pidfile.read_text())
            if descendant:
                try:os.kill(descendant,signal.SIGKILL)
                except ProcessLookupError:pass

    def test_stalled_sudo_and_ps_still_escalate_and_require_group_exit(self):
        expired = subprocess.TimeoutExpired(["worker"], 3000)
        for remaining in ("", "99 2485 R"):
            worker, term, kill = Mock(pid=2485), Mock(), Mock()
            events = Mock()
            events.attach_mock(worker.wait, "worker_wait")
            events.attach_mock(kill.wait, "kill_wait")
            worker.wait.side_effect = [expired, 0]
            kill.wait.side_effect = [subprocess.TimeoutExpired(["sudo"], 30), 0]
            probes = [subprocess.TimeoutExpired(["ps"], 5), "", remaining]
            with self.subTest(remaining=remaining), \
                    patch.object(subprocess, "Popen", side_effect=[worker, term, kill]) as start, \
                    patch.object(subprocess, "check_output", side_effect=probes) as inspect, \
                    patch.object(subprocess, "run", side_effect=AssertionError("must not kill sudo")):
                with self.assertRaises(isolation.CleanupError if remaining else subprocess.TimeoutExpired) as raised:
                    ci.run_private(["worker"], self.root, self.root/"timeout.log", {}, 3000, privileged=True)
                if not remaining:
                    self.assertIs(raised.exception, expired)
                self.assertEqual([call.args[0] for call in start.call_args_list[1:]],
                                 [["sudo", "-n", "/bin/kill", sig, "--", "-2485"] for sig in ("-TERM", "-KILL")])
                self.assertEqual(events.mock_calls, [call.worker_wait(timeout=3000), call.kill_wait(timeout=30),
                                                     call.kill_wait(), call.worker_wait(timeout=5)])
                kill.kill.assert_not_called()
                self.assertTrue(all(call.kwargs["timeout"] == 5 for call in inspect.call_args_list))

    def test_privileged_account_setup_is_never_allowed_on_a_developer_machine(self):
        with patch.dict(os.environ,dict(GITHUB_ACTIONS="false")):
            with self.assertRaisesRegex(RuntimeError,"GitHub-hosted"):
                isolation.PrivateUser(self.root,["isolation.log"])

    def test_macos_cleanup_unmounts_only_the_worker_read_only_metal_volume(self):
        worker = object.__new__(isolation.PrivateUser)
        worker.home = self.root / "worker"
        worker.uid, worker.username = 60001, "ciworker"
        worker.created, worker.moved, worker.macos = True, False, True
        worker.logs = {}
        suffix = Path("Library/Developer/DVTDownloads/MetalToolchain/mounts")
        owned = worker.home / suffix / ("a" * 40)
        writable = worker.home / suffix / ("b" * 40)
        outside = self.root / "other" / suffix / ("a" * 40)
        other_path = worker.home / "other-mounts" / ("a" * 40)
        listing = "\n".join([
            f"/dev/disk9s1 on {owned} (apfs, local, read-only)",
            f"/dev/disk10s1 on {writable} (apfs, local)",
            f"/dev/disk11s1 on {outside} (apfs, local, read-only)",
            f"/dev/disk12s1 on {other_path} (apfs, local, read-only)",
        ])
        with patch.object(worker, "active", return_value=[]), \
                patch.object(worker, "sudo", return_value=subprocess.CompletedProcess([], 0)) as sudo, \
                patch.object(isolation.subprocess, "check_output", return_value=listing):
            worker.close()
        affected = [command.args for command in sudo.call_args_list
                    if command.args[0] in ("/usr/sbin/diskutil", "rm")]
        self.assertEqual(affected, [
            ("/usr/sbin/diskutil", "unmount", owned),
            ("rm", "-rf", worker.home),
        ])

    def test_stalled_service_shutdown_still_stops_the_worker_and_collects_evidence(self):
        worker = object.__new__(isolation.PrivateUser)
        worker.home, worker.destination = self.root / "worker", self.root / "evidence"
        worker.uid, worker.username = 60001, "ciworker"
        worker.original_uid, worker.original_gid = 501, 20
        worker.created, worker.moved, worker.macos = True, True, True
        worker.logs = {}
        for later, confirmed in [(0, True), (5, False)]:
            worker.created = True
            commands, killed = [], []
            def sudo(*arguments, **_):
                commands.append(arguments)
                if arguments[0] == "pkill" and arguments[1] == "-KILL":
                    killed.append(True)
                if arguments[:2] == ("pkill", "-TERM") and not confirmed:
                    raise PermissionError("sudo could not be signalled")
                if arguments[0] == "launchctl":
                    if not killed:
                        raise subprocess.TimeoutExpired(arguments, 60)
                    return subprocess.CompletedProcess([], later)
                return subprocess.CompletedProcess([], 0)
            with self.subTest(confirmed=confirmed), patch.object(worker, "sudo", side_effect=sudo), \
                    patch.object(worker, "active", side_effect=lambda: [] if killed else [9]), \
                    patch.object(worker, "unmount_metal_toolchain"):
                if confirmed:
                    worker.close()
                else:
                    with self.assertRaisesRegex(isolation.CleanupError, "unconfirmed"):
                        worker.close()
                self.assertTrue(killed)
                self.assertEqual(any("collect" in command for command in commands), confirmed)

    def test_kill_retries_a_stalled_inventory_and_drains_late_stops_before_release(self):
        worker = object.__new__(isolation.PrivateUser)
        worker.home, worker.destination = self.root / "worker", self.root / "evidence"
        worker.uid, worker.username = 60001, "ciworker"
        worker.original_uid, worker.original_gid = 501, 20
        worker.created, worker.moved, worker.macos = True, True, False
        worker.logs = {"isolation.log": io.BytesIO()}
        term, kill = Mock(), Mock()
        term.wait.side_effect = [subprocess.TimeoutExpired(["sudo"], 60), 0]
        events = Mock()
        events.attach_mock(term.wait, "term")
        events.attach_mock(kill.wait, "kill")
        inventories = [subprocess.TimeoutExpired(["ps"], 10), [9], [], []]
        with patch.object(worker, "active", side_effect=inventories), \
             patch.object(subprocess, "Popen", side_effect=[term, kill, kill, kill]), \
             patch.object(subprocess, "run") as release:
            release.side_effect = lambda cmd, **kwargs: events.release(cmd[2])
            worker.close()
        self.assertEqual(events.mock_calls[:5], [call.term(timeout=60), call.kill(timeout=60),
                         call.kill(timeout=60), call.kill(timeout=60), call.term()])
        self.assertEqual(events.mock_calls[5:], [call.release(sys.executable), call.release("userdel"), call.release("rm")])

    def test_cleanup_removes_owned_source_evidence_and_cache_but_preserves_ciphertext(self):
        root = self.root / "ci-private"
        ci.prepare(root, "17-1")
        (root / "source").mkdir()
        (root / "native-cache").mkdir()
        ciphertext = self.root / "ci-encrypted/report.tar.age"
        ciphertext.parent.mkdir()
        ciphertext.write_bytes(b"ciphertext")
        ci.clean_private(root, "17-1")
        self.assertFalse(root.exists())
        self.assertEqual(ciphertext.read_bytes(), b"ciphertext")

    def test_cleanup_refuses_other_execution_ownership(self):
        root = self.root / "ci-private"
        ci.prepare(root, "another-run")
        with self.assertRaises(RuntimeError):
            ci.clean_private(root, "17-1")
        self.assertTrue(root.is_dir())

    def test_workspace_preparation_does_not_follow_an_ownership_symlink(self):
        root = self.root / "ci-private"
        root.mkdir()
        outside = self.root / "outside"
        outside.write_text("outside-content")
        (root / ".owned").symlink_to(outside)
        with self.assertRaises(RuntimeError):
            ci.prepare(root, "17-1")
        self.assertEqual(outside.read_text(), "outside-content")


class EncryptionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.evidence = self.root / "private/evidence"
        self.evidence.mkdir(parents=True)
        self.destination = self.root / "encrypted/report.tar.age"
        (self.evidence / "receipt.json").write_text(json.dumps(dict(source_sha="a" * 40, status="passed")))
        (self.evidence / "execution.log").write_text("private source and detailed test output")

    def test_cache_identity_reads_git_tree_and_tracks_root_and_nested_locks(self):
        source = self.root / "worker/source"
        source.mkdir(parents=True)
        (source / "scripts").mkdir()
        ci.write_json(source / "scripts/ci-config.json", {"xcode": "27.0"})
        ci.write_json(self.root / "execution.json", {"control": str(source)})
        lock = source / "nested folder/Package.resolved"
        lock.parent.mkdir()
        git = ["git", "-C", str(source), "-c", "user.name=Fixture", "-c", "user.email=test@example.org"]
        subprocess.run(git + ["init", "-q"], check=True)
        check_output = subprocess.check_output

        def output(command):
            if command[0].endswith("/xcodebuild"):
                return b"Xcode 27.0"
            return check_output(command)

        def commit(path, content):
            path.write_text(content)
            subprocess.run(git + ["add", "."], check=True)
            subprocess.run(git + ["commit", "-qm", "fixture"], check=True)
            return warm.identity(self.root, b"fixture")

        with patch.object(subprocess, "check_output", side_effect=output):
            root_lock = source / "Package.resolved"
            root_only = commit(root_lock, "one")
            first = commit(lock, "first")
            self.assertNotEqual(root_only, first)
            self.assertEqual(first, commit(source / "unrelated", "change"))
            second = commit(lock, "second")
            self.assertNotEqual(first, second)
            self.assertNotEqual(second, commit(root_lock, "two"))

    def test_cache_writes_require_a_verified_default_branch_build(self):
        env = dict(GITHUB_REF="refs/heads/main", GITHUB_RUN_ID="17", GITHUB_RUN_ATTEMPT="1",
                   CI_SOURCE_REPOSITORY=SOURCE, CI_SOURCE_DEFAULT_REF="development", CI_SOURCE_TOKEN="fixture",
                   NATIVE_CACHE_KEY="ab"*32, RUNNER_TEMP=str(self.root), GITHUB_OUTPUT=str(self.root/"output"))
        work = self.root/"ci-private"
        ci.prepare(work, "17-1")
        (work/"worker").mkdir()
        (work/"evidence/worker").mkdir()
        (work/"evidence/worker/dependencies.tar").write_bytes(b"fixture")
        for source, control, status, allowed in (("a","a","passed",True), ("b","a","passed",False),
                                                  ("b","b","passed",False), ("a","a","failed",False)):
            ci.write_json(work/"evidence/receipt.json", dict(kind="full", source_sha=source,
                          control_sha=control, status=status))
            with patch.object(warm,"identity",return_value="tag"), patch.object(ci.GitHub,"api",return_value=dict(object=dict(sha="a"))), patch.object(warm,"transform") as transform:
                for operation in ("prepare", "save"):
                    with patch.dict(os.environ,env):
                        warm.main(operation)
                self.assertEqual(transform.called, allowed)

    if sys.platform == "darwin":
        def test_macos_dependency_archive_is_bound_to_its_inputs(self):
            source, encrypted, restored = [self.root/name for name in ("source", "encrypted", "restored")]
            source.write_bytes(b"private dependency fixture")
            key = os.urandom(32)
            warm.transform(key, "first", "encrypt", source, encrypted)
            self.assertNotIn(source.read_bytes(), encrypted.read_bytes())
            with self.assertRaises(subprocess.CalledProcessError):
                warm.transform(key, "second", "decrypt", encrypted, restored)
            self.assertFalse(restored.exists())
            warm.transform(key, "first", "decrypt", encrypted, restored)
            self.assertEqual(source.read_bytes(), restored.read_bytes())

    def test_actual_age_round_trip_keeps_only_ciphertext_in_publish_directory(self):
        age = os.environ.get("PUBLIC_CI_AGE") or shutil.which("age")
        self.assertTrue(age, "Install the pinned tools before running encryption tests.")
        keygen = str(Path(age).with_name("age-keygen"))
        identity = self.root / "identity.agekey"
        subprocess.run([keygen, "-o", str(identity)], check=True, capture_output=True)
        recipient = subprocess.check_output([keygen, "-y", str(identity)], text=True).strip()
        (self.evidence / "worker").mkdir()
        (self.evidence / "worker/dependencies.tar").write_bytes(b"cache only")
        ci.seal(self.evidence, self.destination, recipient, age)
        encrypted = self.destination.read_bytes()
        self.assertTrue(encrypted.startswith(b"age-encryption.org/v1"))
        self.assertNotIn(b"private source", encrypted)
        self.assertEqual(list(self.destination.parent.iterdir()), [self.destination])
        raw = subprocess.check_output([age, "--decrypt", "-i", str(identity), str(self.destination)])
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            self.assertNotIn("evidence/worker/dependencies.tar", archive.getnames())
            self.assertEqual(archive.extractfile("evidence/execution.log").read(),
                             b"private source and detailed test output")
            self.assertEqual(json.load(archive.extractfile("evidence/receipt.json"))["status"], "passed")

    def test_encryption_failure_leaves_no_uploadable_partial_or_old_ciphertext(self):
        self.destination.parent.mkdir()
        self.destination.write_bytes(b"obsolete report")
        fake_age = self.root / "failing-age"
        fake_age.write_text("#!/bin/sh\nprintf partial\nexit 1\n")
        fake_age.chmod(0o700)
        with self.assertRaises((RuntimeError, BrokenPipeError)):
            ci.seal(self.evidence, self.destination, RECIPIENT, str(fake_age))
        self.assertFalse(self.destination.exists())
        self.assertEqual(list(self.destination.parent.iterdir()), [])
        self.assertTrue((self.evidence / "execution.log").is_file())

    def test_report_links_are_rejected_before_starting_encryption(self):
        (self.evidence / "linked-report").symlink_to("/dev/stdout")
        with patch.object(ci.subprocess,"Popen") as encryption, self.assertRaises(RuntimeError):
            ci.seal(self.evidence,self.destination,RECIPIENT)
        encryption.assert_not_called()
        self.assertFalse(self.destination.exists())


class EvidenceBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root=Path(self.temporary.name)
        self.home=self.root/"worker-home"
        self.evidence=self.home/"work/evidence"
        self.evidence.mkdir(parents=True)
        self.output=self.root/"trusted-copy"

    def collect(self):
        isolation.collect_evidence(self.home,self.output,os.getuid(),os.getuid(),os.getgid())

    def test_regular_worker_reports_are_copied_as_new_nonexecutable_runner_files(self):
        report=self.evidence/"checks/native.json"
        report.parent.mkdir()
        report.write_text('{"status":"passed"}')
        report.chmod(0o777)
        self.collect()
        copied=self.output/"checks/native.json"
        self.assertEqual(copied.read_text(),report.read_text())
        self.assertNotEqual(copied.stat().st_ino,report.stat().st_ino)
        self.assertEqual(copied.stat().st_mode & 0o777,0o600)

    def test_symlinks_hardlinks_and_special_files_cannot_be_imported(self):
        outside=self.root/"runner-owned"
        outside.write_text("unchanged")
        candidate=self.evidence/"receipt.json"
        for kind in ["stdout","runner-file","hardlink","fifo"]:
            with self.subTest(kind=kind):
                if kind=="stdout":candidate.symlink_to("/dev/stdout")
                elif kind=="runner-file":candidate.symlink_to(outside)
                elif kind=="hardlink":os.link(outside,candidate)
                else:os.mkfifo(candidate)
                with self.assertRaises((RuntimeError,OSError)):self.collect()
                self.assertFalse(self.output.exists())
                self.assertEqual(outside.read_text(),"unchanged")
                candidate.unlink()

    def test_worker_cannot_redirect_a_parent_directory_of_the_report_tree(self):
        self.evidence.rmdir()
        (self.home/"work").rmdir()
        (self.home/"work").symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(OSError):self.collect()
        self.assertFalse(self.output.exists())

    def test_trusted_writes_never_follow_links_or_truncate_a_linked_runner_file(self):
        original=self.root/"original"
        original.write_text("keep this")
        output=self.root/"receipt.json"
        output.symlink_to(original)
        with self.assertRaises(OSError):ci.write_json(output,dict(private="data"))
        self.assertEqual(original.read_text(),"keep this")
        output.unlink();os.link(original,output)
        with self.assertRaises(RuntimeError):ci.write_json(output,dict(private="data"))
        self.assertEqual(original.read_text(),"keep this")


class NativeCanaryOwnershipTests(unittest.TestCase):
    def test_driver_and_service_must_match_the_reserved_worker_before_tests_start(self):
        import isolation_canary
        for driver_uid, service_uid, expected_error in ((60001,60001,None), (60001,60001,'shutdown'),
                (501,60001,'Native driver UID'),(60001,501,'Worker-owned CoreSimulatorService')):
            with self.subTest(driver_uid=driver_uid,service_uid=service_uid,error=expected_error), \
                 tempfile.TemporaryDirectory() as state:
                def output(command, **kwargs):
                    if command[:2]==['ps','-ww']:
                        return f'{service_uid} 123 /framework/CoreSimulatorService\n'
                    if command[:3]==['xcrun','simctl','create']:return 'owned-device'
                    if command[:4]==['xcrun','simctl','list','devices']:
                        self.assertIn('available', command, "Do not list every device again during teardown")
                        return json.dumps({'devices':{'com.apple.CoreSimulator.SimRuntime.iOS-27-0':
                            [{'udid':'existing-device','state':'Shutdown'}]}})
                    raise AssertionError(command)
                commands=[]
                def run(command, **kwargs):
                    commands.append(list(command))
                    if command[:3] == ("xcrun", "simctl", "boot"):
                        self.assertEqual(command[3], "owned-device")
                        overrides = Path(state) / "com.apple.CoreSimulator.SimDevice.owned-device/disabled.plist"
                        self.assertEqual(list(Path(state).rglob("disabled.plist")), [overrides])
                        disabled = plistlib.loads(overrides.read_bytes())
                        self.assertEqual(len(disabled), 24)
                        self.assertTrue(disabled["com.apple.chronod"])
                        self.assertTrue(disabled["com.apple.apsd"])
                    if command[:2] == ("xcrun", "simctl") and command[2] in ("shutdown", "delete"):
                        self.assertEqual(kwargs["timeout"], 60)
                        self.assertTrue(kwargs["check"])
                        if command[2] == expected_error:
                            raise subprocess.TimeoutExpired(command, 60)
                with patch.dict(os.environ), patch.object(os,'getuid',return_value=driver_uid), \
                     patch.object(os,'geteuid',return_value=driver_uid), \
                     patch.object(subprocess,'check_output',side_effect=output), \
                     patch.object(subprocess,'run',side_effect=run), \
                     patch.object(subprocess,'Popen',side_effect=AssertionError('Process sampling is not ownership proof')), \
                     contextlib.redirect_stdout(io.StringIO()):
                    source = isolation_canary.NATIVE.replace('__EXPECTED_UID__','60001').replace('/private/var/tmp', state)
                    program = compile(source, 'native-canary', 'exec')
                    if expected_error == 'shutdown':
                        with self.assertRaises(subprocess.TimeoutExpired):exec(program,{})
                    elif expected_error:
                        with self.assertRaisesRegex(AssertionError,expected_error):exec(program,{})
                    else:exec(program,{})
                self.assertEqual(any('test-without-building' in command for command in commands),driver_uid == service_uid == 60001)
                self.assertIn(['xcrun','simctl','shutdown','owned-device'],commands)
                self.assertEqual(['xcrun','simctl','delete','owned-device'] in commands,expected_error != 'shutdown')


class PublicToolTests(unittest.TestCase):
    def test_native_runner_installs_no_simslim(self):
        import install_tools
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.dict(os.environ, dict(RUNNER_TEMP=str(root), GITHUB_PATH=str(root/'path'), CI_NATIVE_TOOLS='true')), \
                 patch.object(install_tools.platform, 'system', return_value='Darwin'), \
                 patch.object(install_tools.platform, 'machine', return_value='arm64'), \
                 patch.object(install_tools, 'install') as download, patch.object(install_tools.subprocess, 'run') as command:
                install_tools.main()
            members = {member for call in download.call_args_list for member in call.args[2]}
            self.assertEqual(members, {'age/age', 'age/age-keygen', 'actionlint'})
            command.assert_called_once_with(['brew', 'install', 'xcodegen'], check=True)


if __name__ == "__main__":
    unittest.main()
