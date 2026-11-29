"""Offline policy boundaries for PR 262. No publication, private reads or execution."""
import copy
import contextlib
from hashlib import sha256
import io
import json
import os
import sys
import time
import unittest
from unittest.mock import Mock, patch
import zipfile

import quality_results as policy


class DeltaPolicyTests(unittest.TestCase):
    def setUp(self):
        self.d = policy.delta
        self.pin = self.d.descriptor()
        self.sha = 'a'*40
        self.ref = self.d.make_reference(self.pin,self.sha,501,10000,'b'*32)
        self.reader = Mock()
        self.proof = {'receipt_sha256':'c'*64}

    def test_one_tree_and_pinned_resource_with_exact_window(self):
        for now in (10000,11800):
            self.d.validate_reference(self.ref,now)
        for now in (9999,11801,True):
            with self.assertRaises(ValueError):
                self.d.validate_reference(self.ref,now)
        for path, field, value in [('identity','candidate_sha',self.d.OLD_HEAD),('identity','candidate_tree',self.d.OLD_TREE),
                                   ('identity','release_expires_at',11801),('artifact','path','other.zip'),
                                   ('artifact','commit','f'*40),('identity','pull_number',258)]:
            changed = copy.deepcopy(self.ref)
            changed[path][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.d.validate_reference(changed,10000)
        with self.assertRaises(ValueError):
            self.d.validate_package(self.pin,b'truncated')
        with self.assertRaises(ValueError):
            self.d.verify(policy,self.ref,self.reader,lambda _:b'',None,10000)

    def test_distinct_approvals_and_exact_review_start(self):
        def stamp(epoch):
            return time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(epoch))

        runs, jobs, approvals = {},{},{}
        for run, role, start, finish in [(501,policy.CONSUMER_JOB,10000,10020),(502,policy.TERMINAL_JOB,10021,10040)]:
            title = ('Formal delta '+self.d.consumer_intent(self.pin,self.sha,self.ref['nonce']) if run==501 else
                     policy.terminal_run_title(self.ref,self.d.C1,501,self.d.HOSTED,self.d.ARCHIVE_SHA))
            runs[run] = dict(id=run,run_attempt=1,workflow_id=policy.FORMAL_WORKFLOW_ID,event='workflow_dispatch',
                             path=policy.consumer.evidence.WORKFLOW_PATH,head_branch=self.d.CONTROL_REF[11:],
                             head_sha=self.sha,repository=dict(id=self.d.REPO_ID,full_name=self.d.REPO),
                             head_repository=dict(id=self.d.REPO_ID),actor={'id':policy.consumer.evidence.TRIGGER_ID},
                             triggering_actor={'id':policy.consumer.evidence.TRIGGER_ID},display_title=title,
                             status='completed',conclusion='success',created_at=stamp(start),updated_at=stamp(finish))
            jobs[run] = [dict(name=role[2],head_sha=self.sha,status='completed',conclusion='success',
                              completed_at=stamp(finish),steps=[dict(name=role[3],status='completed',conclusion='success')])]
            approvals[run] = [dict(state='approved',user={'id':policy.REVIEWER_ID},environments=[dict(name=role[0],id=role[1])])]
        self.reader.latest_run.side_effect = runs.__getitem__
        self.reader.jobs.side_effect = lambda run,attempt: jobs[run]
        self.reader.approvals.side_effect = approvals.__getitem__

        def verify():
            return self.d.verify_approvals(policy,self.reader,self.ref,502,10045)
        self.assertEqual(10040,verify())
        for record, changed in [(runs[501],{'created_at':stamp(10001)}),(runs[501],{'display_title':'Formal delta unrelated'}),
                                (runs[502],{'created_at':stamp(10010)}),(runs[502],{'run_attempt':2}),
                                (approvals[501][0],{'user':{'id':1}}),(approvals[502][0],{'state':'rejected'})]:
            with self.subTest(change=changed), patch.dict(record,changed), self.assertRaises(ValueError):
                verify()

    def test_public_result_bound_to_baseline_and_new_subject(self):
        request = self.d.result(self.ref,502,self.proof)
        env = {'GITHUB_EVENT_NAME':'pull_request','GITHUB_RUN_ID':str(self.d.HOSTED['run_id'])}
        event = {'number':262,'pull_request':{'head':{'sha':self.d.HEAD}}}
        check = dict(id=2000,name=policy.PRIVATE_EVIDENCE_GATE,head_sha=self.d.HEAD,
                     app=dict(id=policy.consumer.APP,slug='new-api-box-formal'),status='completed',conclusion='success',
                     started_at='1970-01-01T02:47:30Z',completed_at='1970-01-01T02:47:31Z')
        self.reader.formal_quality_check.return_value=check
        def signed_readback(body):
            check.update(output={'text':self.d.canonical(body).decode()},external_id=policy.consumer.digest(body))
            return self.d.verify_public(policy,env,self.reader,clock=lambda:10060)
        with patch.object(policy,'ci_premerge_event',return_value=event), patch.object(policy,'validate_ci_evidence_reference'), \
             patch.object(policy,'resolve_ci_candidate'), patch.object(self.d,'current_subject'), \
             patch.object(self.d,'historical_baseline',return_value=self.proof), patch.object(self.d,'verify_approvals',return_value=10045):
            self.assertEqual(request,signed_readback(request))
            for delta in ({'scope':'new-nine-tier-execution'},{'baseline':{}},{'terminal_run':None},
                          {'candidate_tree':self.d.OLD_TREE},{'quality_sha256':'e'*64},{'hosted':policy.REUSE_HOSTED}):
                with self.subTest(delta=delta), self.assertRaises(ValueError):
                    signed_readback(dict(request,**delta))


class AutomaticReleaseTests(unittest.TestCase):
    control = 'a' * 40
    ref = 'refs/heads/codex/formal-quality-auto-v1'
    opened = 10000

    @staticmethod
    def stamp(epoch):
        return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(epoch))

    def setUp(self):
        self.auto = policy.automatic
        self.shadow = dict(schema=self.auto.SCHEMA, mode='shadow', control_ref=self.ref,
                           anchor=self.auto.load_admission(policy)['anchor'])
        anchor = self.shadow['anchor']
        self.subject = {
            'pull_number': anchor['pull_number'] + 1,
            'base_sha': anchor['merge_sha'],
            'candidate_sha': 'e' * 40,
            'candidate_tree': 'f' * 40,
            'premerge_sha': 'd' * 40,
            'changed_files': 2,
        }
        self.hosted = dict(anchor['hosted'], run_id=anchor['hosted']['run_id'] + 1)
        self.review = {'authority': 'Independent reviewer', 'source': 'review-receipt-42',
                       'scope': 'German artifact delivery'}
        evidence_bytes = b'explicit regression evidence'
        decision = dict(self.review, verdict='ACCEPT_SCOPED', subject=self.subject, hosted=self.hosted,
                        baseline_proof_sha256=anchor['proof_sha256'],
                        members={'result.log': sha256(evidence_bytes).hexdigest()})
        raw_decision = policy.consumer.canonical(decision)
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w') as archive:
            archive.writestr('review.json', raw_decision)
            archive.writestr('result.log', evidence_bytes)
        self.package = stream.getvalue()
        self.admission = dict(self.shadow, mode='release', subject=self.subject, hosted=self.hosted,
                              archive=dict(commit='c'*40, path='preparation/approved.zip',
                                           bytes=len(self.package), sha256=sha256(self.package).hexdigest()),
                              review=dict(self.review, sha256=sha256(raw_decision).hexdigest()),
                              not_before=9900, expires_at=12200, nonce='b'*32)
        self.reader = Mock()
        trigger = {'id': policy.consumer.evidence.TRIGGER_ID}
        self.run = dict(id=500, run_attempt=1, workflow_id=policy.FORMAL_WORKFLOW_ID,
                        path=policy.consumer.evidence.WORKFLOW_PATH, event='workflow_dispatch',
                        head_branch=self.ref.removeprefix('refs/heads/'), head_sha=self.control,
                        repository={'id':1423238398, 'full_name':policy.REPOSITORY},
                        head_repository={'id':1423238398}, actor=trigger, triggering_actor=trigger,
                        status='completed', conclusion='success', created_at=self.stamp(self.opened),
                        updated_at=self.stamp(10010), display_title=self.auto.run_title(policy, self.admission, self.control))
        self.jobs = [dict(id=index, run_id=500, run_attempt=1, name=job[0], head_sha=self.control,
                          status='completed', conclusion='success', started_at=self.stamp(10000+index*2),
                          completed_at=self.stamp(10000+index*2+1),
                          steps=[{'name':job[1], 'status':'completed', 'conclusion':'success'}])
                     for index,job in enumerate((self.auto.EVIDENCE_JOB,self.auto.FINAL_JOB), start=1)]
        self.reader.latest_run.return_value = self.run
        self.reader.jobs.return_value = self.jobs

    def test_verified_machine_jobs_require_exact_first_attempt_and_dependency(self):
        def verify(now=10010):
            return self.auto.verify_run(policy, self.reader, self.admission, 500, self.control, self.ref,
                                        now, state='completed')
        self.assertEqual((10000,10010), verify())
        self.reader.approvals.assert_not_called()
        for row, change in ((self.run, {'run_attempt': 2}), (self.run, {'actor': {'id': 1}}),
                            (self.run, {'display_title': 'different admission'}),
                            (self.jobs[0], {'conclusion': 'failure'}),
                            (self.jobs[1], {'started_at': self.stamp(10001)}),
                            (self.jobs[1], {'id': self.jobs[0]['id']})):
            with self.subTest(change=change), patch.dict(row, change), self.assertRaises(ValueError):
                verify()
        with self.assertRaises(ValueError):
            verify(11801)
        with self.assertRaises(ValueError):
            self.auto.verify_run(policy, self.reader, self.admission, 500, self.control,
                                 self.ref[:-1]+'2', 10010, state='completed')

    def test_shadow_never_enters_publisher(self):
        self.auto.validate_admission(policy, self.shadow, release=False)
        fetch = Mock()
        with patch.object(self.auto, 'load_admission', return_value=self.shadow), self.assertRaises(ValueError):
            self.auto.verify_for_signing(policy, self.reader, fetch, 500, self.control, self.ref, clock=lambda:10010)
        fetch.assert_not_called()
        self.reader.latest_run.assert_not_called()

    def test_package_and_signature_bind_the_enrolled_decision(self):
        self.auto.validate_admission(policy, self.admission, release=True)
        self.auto.verify_private(policy, self.admission, lambda _: self.package)
        with self.assertRaises(ValueError):
            self.auto.verify_private(policy, self.admission, lambda _: self.package[:-1])
        with self.assertRaises(ValueError):
            self.auto.verify_private(policy, dict(self.admission, subject=dict(self.subject, candidate_sha='8'*40)),
                                     lambda _: self.package)
        request = self.auto.result(policy, self.admission, 500, self.control, self.ref, self.opened)
        policy.validate_timed_artifact(request, 10010)
        self.assertEqual(1800, request['expires_at'] - request['artifact']['identity']['release_not_before'])
        with self.assertRaises(ValueError):
            self.auto.validate_result(policy, self.auto.result(policy, self.admission, 500, self.control,
                                                              self.ref, 10401), 10402)
        with self.assertRaises(ValueError):
            policy.validate_timed_artifact(dict(request, candidate_sha='8'*40), 10010)

    def test_native_cli_prints_the_automatic_subject(self):
        result = self.auto.result(policy, self.admission, 500, self.control, self.ref, self.opened)
        output = io.StringIO()
        environment = {'QUALITY_RESULTS': '{"backend":"success","frontend":"success","database":"success"}',
                       'GITHUB_TOKEN': 'inert-fixture-token'}
        with patch.object(sys, 'argv', ['quality_results.py', 'public-terminal']), patch.dict(os.environ, environment), \
             patch.object(policy, 'ci_premerge_event'), patch.object(policy, 'verify_public_terminal', return_value=result), \
             contextlib.redirect_stdout(output):
            policy.main()
        self.assertEqual(json.loads(output.getvalue()), {
            'schema': self.auto.TERMINAL_SCHEMA, 'candidate_sha': self.subject['candidate_sha'],
            'candidate_tree': self.subject['candidate_tree'], 'admission_id': policy.consumer.digest(self.admission),
        })

    def test_current_subject_rejects_an_already_merged_candidate_or_drift(self):
        repo = {'id':1423238398, 'full_name':policy.REPOSITORY}
        pr = dict(number=self.subject['pull_number'], state='open', merged=False, draft=False,
                  changed_files=self.subject['changed_files'],
                  head={'repo':repo, 'sha':self.subject['candidate_sha']},
                  base={'repo':repo, 'sha':self.subject['base_sha'], 'ref':'main'})
        self.reader.repository.return_value = repo
        self.reader.pull.return_value = pr
        commit = lambda sha, parents: {'sha':sha, 'tree':{'sha':self.subject['candidate_tree']},
                                       'parents':[{'sha':parent} for parent in parents]}
        self.reader.commit.side_effect = {
            self.subject['candidate_sha']:commit(self.subject['candidate_sha'], [self.subject['base_sha']]),
            self.subject['premerge_sha']:commit(self.subject['premerge_sha'],
                                                [self.subject['base_sha'],self.subject['candidate_sha']]),
        }.__getitem__
        with patch.object(policy, 'verify_hosted_jobs') as check:
            self.auto.verify_subject(policy, self.reader, self.admission)
            check.assert_called_once()
            for change in ({'merged':True}, {'draft':True}, {'head':dict(pr['head'],sha='8'*40)}):
                with self.subTest(change=change), patch.dict(pr, change), self.assertRaises(ValueError):
                    self.auto.verify_subject(policy, self.reader, self.admission)


if __name__ == '__main__':
    unittest.main()
